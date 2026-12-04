# /// script
# dependencies = ["aioquic==1.3.0"]
# ///
"""Loopback HTTP/3 origin for inspection smoke tests."""

import argparse
import asyncio

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration


class Origin(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic)
        self.requests = {}

    def quic_event_received(self, event):
        for message in self.http.handle_event(event):
            if isinstance(message, HeadersReceived):
                self.requests.setdefault(message.stream_id, (dict(message.headers), bytearray()))
            elif isinstance(message, DataReceived) and message.stream_id in self.requests:
                _, body = self.requests[message.stream_id]
                body.extend(message.data)
                if len(body) > 64 * 1024:
                    self.close()
                    return
            else:
                continue
            if message.stream_ended:
                headers, body = self.requests.pop(message.stream_id)
                response = headers[b":method"] + b" " + headers[b":path"] + b"\n" + body
                self.http.send_headers(
                    message.stream_id,
                    [(b":status", b"200"), (b"content-type", b"text/plain")],
                )
                self.http.send_data(message.stream_id, response, end_stream=True)


async def run(args):
    config = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
    config.load_cert_chain(args.certificate, args.key)
    server = await serve("127.0.0.1", args.port, configuration=config, create_protocol=Origin)
    print("HTTP/3 origin ready", flush=True)
    try:
        await asyncio.Event().wait()
    finally:
        server.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("certificate")
    parser.add_argument("key")
    parser.add_argument("--port", type=int, default=18443)
    asyncio.run(run(parser.parse_args()))
