import json
import logging
import signal
import socketserver
import threading

from .cef import parse
from .config import Config
from .detector import Detector
from .dashboard import make_server as make_dashboard
from .notifications import notify
from .store import Store

LOG = logging.getLogger("unifi-monitor")


class Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        data = self.request[0]
        message = data.decode("utf-8", errors="replace").strip("\x00\r\n")
        event = parse(message)
        if not event:
            LOG.debug("ignored non-CEF event from %s", self.client_address[0])
            return
        app = self.server.app  # type: ignore[attr-defined]
        app.store.add_event(event, self.client_address[0])
        for alert in app.detector.inspect(event):
            payload = alert.to_dict()
            LOG.warning("THREAT %s", json.dumps(payload, sort_keys=True))
            threading.Thread(target=app.notify, args=(payload,), daemon=True).start()


class App:
    def __init__(self, config: Config):
        self.config = config
        self.store = Store(config.db_path)
        self.detector = Detector(self.store, config)

    def notify(self, payload: dict) -> None:
        notify(payload, self.config, self.config.webhook_token)


class Server(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    config = Config.from_env()
    server = Server((config.host, config.port), Handler)
    server.app = App(config)  # type: ignore[attr-defined]
    dashboard = make_dashboard(config.dashboard_host, config.dashboard_port, server.app.store)  # type: ignore[attr-defined]
    dashboard_thread = threading.Thread(target=dashboard.serve_forever, name="dashboard", daemon=True)
    dashboard_thread.start()
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=server.shutdown, daemon=True).start())
    LOG.info("listening for UniFi CEF syslog on udp://%s:%s", config.host, config.port)
    LOG.info("dashboard available at http://%s:%s", config.dashboard_host, config.dashboard_port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        dashboard.shutdown()
        dashboard.server_close()
        server.server_close()
        server.app.store.close()  # type: ignore[attr-defined]
