# jp-home-pool

Auto-refreshed Mihomo proxy-provider pool of strict-screened Japan
residential VPN Gate nodes.

Cleanliness is prioritized over redundancy: the pool publishes 5-8 nodes
and refuses to publish fewer than 5, keeping the previous pool instead.
Each node must be Japan / OpenVPN TCP / non-public-vpn, pass a conservative
OpenVPN directive whitelist, have IPQuery country=JP with risk_score=0 and
mobile/VPN/Tor/proxy/datacenter flags all false, and show a Japanese
residential-broadband PTR hostname via ipapi.is. Metadata lookup failure
rejects the node.

- `gen_pool.py` regenerates `pool.yaml` from the VPN Gate server list.
- GitHub Actions runs it about every 6 hours (with a backup trigger) and
  commits changes.
- Nodes are public volunteers and rotate often; each carries
  `dialer-proxy: "前置"`, expecting a front proxy group named 前置
  in the client config. No private credentials are stored here.
- These checks reduce datacenter/proxy-flag risk; they cannot guarantee
  household ownership or future IP reputation.
