# jp-home-pool

Auto-refreshed Mihomo proxy-provider pool of Japan residential VPN Gate
nodes (TCP only, public-vpn relays excluded, hosting ASNs screened out).

- `gen_pool.py` regenerates `pool.yaml` from the VPN Gate server list.
- GitHub Actions runs it every 6 hours and commits changes.
- Nodes are public volunteers and rotate often; each carries
  `dialer-proxy: "前置"`, expecting a front proxy group named 前置
  in the client config. No private credentials are stored here.
