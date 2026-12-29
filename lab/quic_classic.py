"""Client QUIC d'une implémentation indépendante (aioquic), sans post-quantique."""
import asyncio
import socket
import ssl
import sys

from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection


async def main(host: str, port: int, name: str) -> None:
    configuration = QuicConfiguration(is_client=True, alpn_protocols=["hq-interop"], server_name=name)
    configuration.verify_mode = ssl.CERT_NONE
    # aioquic.asyncio.connect impose une socket IPv6 : on ouvre nous-mêmes une socket IPv4,
    # pour fonctionner aussi sur un noyau sans IPv6.
    address = (socket.gethostbyname(host), port)
    loop = asyncio.get_running_loop()
    transport, client = await loop.create_datagram_endpoint(
        lambda: QuicConnectionProtocol(QuicConnection(configuration=configuration)),
        local_addr=("0.0.0.0", 0),
        family=socket.AF_INET,
    )
    try:
        client.connect(address)
        await client.wait_connected()
        await client.ping()
        client.close()
        await client.wait_closed()
    finally:
        transport.close()
    print(f"QUIC aioquic OK {host}:{port}")


asyncio.run(main(sys.argv[1], int(sys.argv[2]), sys.argv[3]))
