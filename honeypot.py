import socket
import logging
import threading
from datetime import datetime

#サーバー設定
HOST = '0.0.0.0'
PORT = 10023  # Telnetでよく使われる23番ポートは避けるのが無難
RECVBUFSIZE = 1024

#ロギング設定
logging.basicConfig(
    filename='honeypot.log',
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] (%(threadName)s) %(message)s'
)

#シナリオ設定
PROJECT_NAME = "Project NE"
MOTD = f"""
Welcome to the "{PROJECT_NAME}" Staging Server.
WARNING: All activities on this system are monitored.
Last login: {datetime.now().strftime('%a %b %d %H:%M:%S %Y')} from 172.16.1.105

"""

#偽のファイルシステム
fake_fs = {
    "/": {
        "type": "directory",
        "content": {
            "README.txt": {
                "type": "file",
                "content": f"This server contains critical assets for {PROJECT_NAME}.\n"
                           f"The core module is encrypted. Use the 'ne_auth_tool' for access.\n"
                           f"The passphrase was discussed in the recent development logs."
            },
            "ne_core_module.dat.gpg": {"type": "file", "content": None},
            "ne_auth_tool": {"type": "executable", "content": None},
            "dev_logs": {
                "type": "directory",
                "content": {
                    "2025-08-04_meeting.log": {
                        "type": "file",
                        "content": "Meeting Notes:\n"
                                   "- Project NE is on schedule.\n"
                                   "- Security audit passed.\n"
                                   "- Reminder: The new auth passphrase is a combination of a mythical creature and the project's start year (2024)."
                    }
                }
            }
        }
    }
}


class ClientState:
    def __init__(self, conn, addr):
        self.conn = conn
        self.addr = addr
        self.current_path = "/"
        self.username = "guest"
        self.flags = {
            "read_readme": False,
            "read_log": False
        }

def get_node_from_path(path_str):
    current_node = fake_fs["/"]
    if path_str == "/":
        return current_node
    
    parts = [part for part in path_str.strip("/").split("/") if part]
    for part in parts:
        if current_node["type"] == "directory" and part in current_node["content"]:
            current_node = current_node["content"][part]
        else:
            return None
    return current_node

def resolve_path(current_path, target_path):
    if target_path.startswith('/'):
        path_parts = []
    else:
        path_parts = [part for part in current_path.strip('/').split('/') if part]

    target_parts = target_path.split('/')
    
    for part in target_parts:
        if part == '..':
            if path_parts:
                path_parts.pop()
        elif part != '.' and part != '':
            path_parts.append(part)
            
    resolved_path = '/' + '/'.join(path_parts)
    return resolved_path

def handle_client(conn, addr):
    client_ip = addr[0]
    thread_name = threading.current_thread().name
    logging.info(f"Accepted connection from {client_ip}:{addr[1]}")
    
    state = ClientState(conn, addr)

    try:
        #ログインシーケンス
        conn.sendall(b"login: ")
        username = conn.recv(RECVBUFSIZE).decode(errors='ignore').strip()
        state.username = username if username else "unknown"
        
        conn.sendall(b"Password: ")
        password = conn.recv(RECVBUFSIZE).decode(errors='ignore').strip()
        
        logging.info(f"[{client_ip}] Login attempt: user='{state.username}' pass='{password}'")
        
        conn.sendall(MOTD.encode())

        #メインコマンドループ
        while True:
            prompt = f"{state.username}@project-ne:{state.current_path}$ "
            conn.sendall(prompt.encode())
            
            data = conn.recv(RECVBUFSIZE)
            if not data:
                break
                
            command_full = data.decode(errors='ignore').strip()
            logging.info(f"[{client_ip}] Received command: '{command_full}'")
            
            parts = command_full.split()
            if not parts:
                continue
            
            command = parts[0]
            args = parts[1:]

            #コマンド処理
            if command == "exit" or command == "quit":
                break
            
            elif command == "ls":
                node = get_node_from_path(state.current_path)
                if node and node["type"] == "directory":
                    output = "\n".join(node["content"].keys()) + "\n"
                    conn.sendall(output.encode())
                else:
                    conn.sendall(b"ls: cannot access directory: No such file or directory\n")

            elif command == "pwd":
                conn.sendall(f"{state.current_path}\n".encode())

            elif command == "cd":
                if not args:
                    target_dir = "/"
                else:
                    target_dir = args[0]
                
                new_path = resolve_path(state.current_path, target_dir)
                node = get_node_from_path(new_path)

                if node and node["type"] == "directory":
                    state.current_path = new_path
                else:
                    conn.sendall(f"cd: {target_dir}: No such file or directory\n".encode())

            elif command == "cat":
                if not args:
                    continue
                target_path_str = resolve_path(state.current_path, args[0])
                node = get_node_from_path(target_path_str)

                if node and node["type"] == "file":
                    if node["content"]:
                        conn.sendall(node["content"].encode() + b"\n")
                        if "README.txt" in target_path_str:
                            state.flags["read_readme"] = True
                        if "meeting.log" in target_path_str:
                            state.flags["read_log"] = True
                    else:
                        conn.sendall(f"cat: {args[0]}: Cannot read this file type.\n".encode())
                else:
                    conn.sendall(f"cat: {args[0]}: No such file or directory\n".encode())
            
            elif command == "./ne_auth_tool" or command == "ne_auth_tool":
                conn.sendall(b"Enter passphrase: ")
                passphrase = conn.recv(RECVBUFSIZE).decode(errors='ignore').strip()
                logging.warning(f"[{client_ip}] CRITICAL: Passphrase attempted for ne_auth_tool: '{passphrase}'")
                conn.sendall(b"[Error] Authentication failed. Incorrect passphrase.\n")
            
            else:
                conn.sendall(f"{command}: command not found\n".encode())

    except (ConnectionResetError, BrokenPipeError):
        logging.warning(f"[{client_ip}] Client disconnected unexpectedly.")
    except Exception as e:
        logging.error(f"[{client_ip}] An error occurred: {e}")
    finally:
        logging.info(f"Closing connection from {client_ip}:{addr[1]}")
        conn.close()


def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((HOST, PORT))
        s.listen(5)
        
        print(f"[*] Listening on {HOST}:{PORT}")
        logging.info(f"Server started and listening on {HOST}:{PORT}")
        
        try:
            while True:
                conn, addr = s.accept()
                thread = threading.Thread(target=handle_client, args=(conn, addr))
                thread.daemon = True 
                thread.start()
        except KeyboardInterrupt:
            print("\n[*] Server is shutting down.")
            logging.info("Server is shutting down by user.")

if __name__ == "__main__":
    main()