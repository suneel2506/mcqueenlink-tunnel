# MCQUEENLINK TUNNEL — System & Frontend Architecture

## 1. End-to-End Platform Architecture (Target Phases 1–10)

```text
Internet Clients
   │
   ▼
Owned Domain DNS (A / AAAA / CNAME)
   │
   ▼
Public Ingress / Future VPS Relay (Caddy / Nginx / Go Ingress)
   │  (Required if home ISP uses CGNAT without public IPv6)
   ├──────────────────────────┐
   ▼                          ▼
Go Control API (REST/WS)   HTTP/QUIC Ingress Router
   │                          │
   ▼                          ▼
PostgreSQL (+ Redis) ◄───► Tunnel Registry & Session Manager
                              ▲
                              │ Outbound QUIC / TLS 1.3 (mutual auth)
                              │
                    MCQUEENLINK Agent (Debian Linux / Windows)
                              │
                              ▼
                  Explicitly Configured Local Origins
```

## 2. Phase 1 Frontend Repository Layout

```text
src/
├── components/
│   ├── ui/           # Button, Card, Modal, ConfirmDialog, StatusIndicator, Toast, EmptyState
│   ├── charts/       # TrafficAreaChart, RequestDistributionChart, TopologyDiagram
│   ├── navigation/   # PublicHeader, PublicFooter, DashboardSidebar, DashboardTopbar
│   └── tables/       # TunnelHealthTable
├── layouts/          # PublicLayout, DashboardLayout
├── pages/
│   ├── public/       # Home, Features, Docs, Pricing, Status, Contact, Login, Register, ResetPassword
│   ├── dashboard/    # OverviewPage
│   ├── tunnels/      # TunnelsPage, TunnelDetailsPage, CreateTunnelModal
│   ├── connectors/   # ConnectorsPage
│   ├── domains/      # DomainsPage
│   ├── dns/          # DnsRecordsPage
│   ├── security/     # SecurityPage
│   ├── analytics/    # TrafficPage, AnalyticsPage, LogsPage
│   ├── users/        # UsersPage
│   └── settings/     # ApiTokensPage, SettingsPage
├── contexts/         # RouterContext, ThemeContext, AppStateContext
├── hooks/            # useToast, useFilteredTunnels
├── services/         # apiClient.ts (10 typed APIs), demoFixtures.ts
├── types/            # Domain & API TypeScript interfaces
└── utils/            # Pure validators, tunnelState helpers, node:test unit suites
```
