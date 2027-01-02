"""Stands in for the gateway on the control socket of an executor under test
(tests/test_sandbox_isolation.py): one job per line on standard input, one reply per line on
standard output, both JSON with base64 blobs. It runs in a container of the executor image,
which holds protocol.py."""

import base64
import json
import os
import socket
import sys

sys.path.append("/opt/papaia-sandbox")

import protocol  # noqa: E402

PATH = "/run/papaia-sandbox/control.sock"


def main() -> None:
    try:
        os.unlink(PATH)
    except FileNotFoundError:
        pass
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(PATH)
    os.chmod(PATH, 0o660)
    server.listen(4)
    print(json.dumps({"listening": True}), flush=True)
    connection = None
    for line in sys.stdin:
        job = json.loads(line)
        if connection is None:
            connection, _ = server.accept()
            connection.settimeout(120)
            hello, _ = protocol.receive_message(connection, 0, 0)
            assert hello["type"] == "hello", hello
        blobs = [base64.b64decode(blob) for blob in job.pop("blobs")]
        try:
            protocol.send_message(connection, job, blobs)
            header, attached = protocol.receive_message(connection, 64 << 20, 256 << 20)
        except (OSError, protocol.ProtocolError) as error:
            connection.close()
            connection = None
            print(json.dumps({"lost": type(error).__name__}), flush=True)
            continue
        reply = [base64.b64encode(blob).decode() for blob in attached]
        print(json.dumps({"header": header, "blobs": reply}), flush=True)


if __name__ == "__main__":
    main()
