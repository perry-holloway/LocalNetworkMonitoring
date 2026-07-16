from dataclasses import dataclass
import ipaddress


@dataclass(frozen=True)
class WatchedAsset:
    network: ipaddress.IPv4Network | ipaddress.IPv6Network
    name: str
    sensitivity: str = "normal"

    @property
    def match_value(self) -> str:
        if self.network.prefixlen == self.network.max_prefixlen:
            return str(self.network.network_address)
        return str(self.network)


def parse_watched_assets(value: str) -> tuple[WatchedAsset, ...]:
    assets = []
    for item in value.split(";"):
        item = item.strip()
        if not item:
            continue
        try:
            target, metadata = item.split("=", 1)
        except ValueError as exc:
            raise ValueError("WATCHED_ASSETS entries must look like address=name[:sensitivity]") from exc
        name, _, sensitivity = metadata.partition(":")
        sensitivity = (sensitivity or "normal").strip().lower()
        if sensitivity not in {"normal", "high", "critical"}:
            raise ValueError("watched asset sensitivity must be normal, high, or critical")
        network = ipaddress.ip_network(target.strip(), strict=False)
        assets.append(WatchedAsset(network, name.strip() or target.strip(), sensitivity))
    return tuple(sorted(assets, key=lambda asset: asset.network.prefixlen, reverse=True))


def match_watched_asset(address: str | None, assets: tuple[WatchedAsset, ...]) -> WatchedAsset | None:
    if not address:
        return None
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return None
    for asset in assets:
        if ip.version == asset.network.version and ip in asset.network:
            return asset
    return None
