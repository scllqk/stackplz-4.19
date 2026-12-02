#!/usr/bin/env python3
"""stackplz RPC 客户端（仅标准库）。

协议：TCP，请求/响应均为「4 字节小端长度 + JSON」。

    ./stackplz --rpc --stack            # 服务端，默认监听 127.0.0.1:41718

用法：
    python3 rpc_client.py --pid 1234 --addr 0x70ddfd63f0 --type x --len 4
    python3 rpc_client.py --pid 1234 --addr 0xffffff93c5beb634 --type x --kernel
    python3 rpc_client.py --pid 1234 --addr 0x7f... --type w --len 8

注意：本脚本只负责把请求发出去并打印服务端应答；
断点命中后的输出在服务端（stackplz）的 stdout 上。
"""
import argparse
import json
import socket
import struct
import sys


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("服务端关闭了连接")
        buf += chunk
    return buf


def send_request(sock, payload: dict):
    data = json.dumps(payload, separators=(",", ":")).encode()
    sock.sendall(struct.pack("<I", len(data)) + data)
    size = struct.unpack("<I", recv_exact(sock, 4))[0]
    return json.loads(recv_exact(sock, size).decode())


def main():
    ap = argparse.ArgumentParser(description="stackplz RPC 客户端")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=41718,
                    help="与服务端 --rpc-path 一致，默认 127.0.0.1:41718")
    ap.add_argument("--pid", type=int, required=True, help="目标 pid")
    ap.add_argument("--addr", required=True, help="断点地址，支持 0x 前缀")
    ap.add_argument("--type", default="x", choices=["r", "w", "rw", "x"],
                    help="断点类型（默认 x=执行）")
    ap.add_argument("--len", type=int, default=4,
                    help="断点长度：执行必须 4；r/w/rw 取 1/2/4/8")
    ap.add_argument("--kernel", action="store_true",
                    help="地址为内核地址（0xffffff... 会自动识别）")
    args = ap.parse_args()

    payload = {
        "brk_pid": args.pid,
        "brk_len": args.len,
        "brk_type": args.type,
        "brk_addr": args.addr,
    }
    if args.kernel:
        payload["brk_kernel"] = True

    try:
        with socket.create_connection((args.host, args.port), timeout=10) as sock:
            resp = send_request(sock, payload)
    except Exception as e:
        print(f"请求失败: {e}", file=sys.stderr)
        return 1

    print(json.dumps(resp, ensure_ascii=False, indent=2))
    return 0 if resp.get("status") == "ok" else 2


if __name__ == "__main__":
    sys.exit(main())
