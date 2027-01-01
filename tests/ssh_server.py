"""A real SSH server on this machine, which records every login attempt."""

import socket
import threading

import paramiko


class SSHServer:
    def __init__(
        self,
        *host_keys,
        password="fictional-password",
        public_key=None,
        exit_status=0,
        replies=None,
    ):
        self.host_keys = list(host_keys)
        self.password, self.public_key, self.exit_status = password, public_key, exit_status
        # Command -> (exit status, output). Without replies, every command ends with exit_status.
        self.replies = replies
        self.attempts, self.commands, self.transports = [], [], []
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            transport = paramiko.Transport(client)
            for key in self.host_keys:
                transport.add_server_key(key)
            self.transports.append(transport)
            transport.start_server(event=threading.Event(), server=_Session(self))

    def close(self):
        if self.listener.fileno() == -1:  # already closed
            return
        self.listener.shutdown(socket.SHUT_RDWR)  # wakes up accept()
        self.listener.close()
        for transport in self.transports:
            transport.close()


class _Session(paramiko.ServerInterface):
    def __init__(self, server):
        self.server = server

    def get_allowed_auths(self, username):
        return "password,publickey"

    def check_auth_none(self, username):
        self.server.attempts.append(("none", username))
        return paramiko.AUTH_FAILED

    def check_auth_password(self, username, password):
        self.server.attempts.append(("password", username))
        ok = password == self.server.password
        return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        self.server.attempts.append(("publickey", username))
        ok = key == self.server.public_key
        return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED

    def check_channel_exec_request(self, channel, command):
        self.server.commands.append(command)
        if self.server.exit_status is None:
            return False

        def finish():
            status, output = self.server.exit_status, b""
            if self.server.replies is not None:
                reply = self.server.replies.get(command.decode(), (127, b""))
                if reply is None:
                    return  # never answers
                status, output = reply
            try:
                channel.sendall(output)
                channel.send_exit_status(status)
            except (OSError, EOFError):
                pass  # the client stopped reading
            channel.close()

        # The reply to the request must leave first.
        threading.Timer(0.05, finish).start()
        return True
