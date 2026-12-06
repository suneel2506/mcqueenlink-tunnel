import React, { useState } from 'react';
import { Panel, Button } from '../../components/ui/Primitives';
import { TopologyDiagram } from '../../components/charts/TopologyDiagram';
import { API_SERVICE_CATALOG } from '../../services/apiClient';
import { useRouter } from '../../contexts/RouterContext';

type DocTab = 'architecture' | 'auth' | 'repository' | 'roadmap' | 'parity' | 'debian' | 'api';

const REPO_TREE = `mcqueenlink/
├── src/                          # Active React 19 + TypeScript + Vite + Tailwind Frontend
│   ├── components/               # Primitives, Charts, TopologyDiagram, Navigation, Tables
│   ├── layouts/                  # PublicLayout & DashboardLayout
│   ├── pages/                    # public (Home, Features, HowItWorks, Downloads, Security, FairUse, Docs, Auth), dashboard, tunnels, connectors, domains, dns, security, analytics, users, settings
│   ├── contexts/                 # RouterContext, ThemeContext, AuthContext, AppStateContext
│   ├── services/                 # Typed REST + Auth + WebSocket clients + demoFixtures
│   └── utils/                    # Validators, password strength, auth guards, node:test suites
├── backend/                      # Active Go 1.22+ net/http Control Server & PostgreSQL (pgx/v5)
│   ├── cmd/server/main.go        # HTTP/WS server & migration CLI (--migrate-up / --migrate-down)
│   ├── internal/                 # auth (Argon2id + HS256 JWT), config, handlers, middleware (CORS/CSRF/RBAC/RateLimit), services, repositories, websocket, database
│   ├── migrations/               # 001_initial_schema.{up,down}.sql, 002_auth_and_sessions.{up,down}.sql
│   ├── api/openapi.yaml          # OpenAPI 3.1 contract (REST, Auth, WebSocket)
│   └── tests/                    # Go API, tenant isolation, WebSocket, and auth suites
├── connector/                    # Planned Phase 7 (Go QUIC/TLS 1.3 agent for Debian & Windows)
├── relay/                        # Planned Phase 9 (Public VPS relay nodes for CGNAT traversal)
└── docker-compose.yml            # PostgreSQL 16 + Go backend + Caddy/Nginx Debian stack`;

const ROADMAP_ROWS = [
  { phase: 'Phase 1', scope: 'Free public platform website redesign, design system, dark/light themes, interactive dashboard foundation', status: 'Verified' },
  { phase: 'Phase 2', scope: 'Standalone public pages, Argon2id registration/login, email verification, password reset, rotating HttpOnly refresh cookies, RBAC & Migration 002', status: 'Implemented (Verify Go tests on Debian)' },
  { phase: 'Phase 3', scope: 'Redesigned customer dashboard workspace & dedicated Super Admin control area', status: 'Not Started' },
  { phase: 'Phase 4', scope: 'Full tunnel management workflows, route rules, and persistent workspace member invitations', status: 'Not Started' },
  { phase: 'Phase 5', scope: 'Connector registration tokens, heartbeat tracking, and live agent fleet health', status: 'Not Started' },
  { phase: 'Phase 6', scope: 'Custom domain verification, automated TLS issuance, and DNS provider integration', status: 'Not Started' },
  { phase: 'Phase 7', scope: 'Compiled Go QUIC/TLS 1.3 connector binaries for Debian Linux & Windows + HTTP forwarding', status: 'Not Started' },
  { phase: 'Phase 8', scope: 'Server-enforced access policies, IP rules, rate limits, Prometheus metrics & live logs', status: 'Not Started' },
  { phase: 'Phase 9', scope: 'External VPS relay mesh for CGNAT traversal, TCP forwarding, and failover', status: 'Not Started' },
  { phase: 'Phase 10', scope: 'Security hardening audit, load/fuzz testing, and signed Debian/Windows releases', status: 'Not Started' },
];

const AUTH_ENDPOINTS = [
  { method: 'POST', path: '/api/v1/auth/register', summary: 'Create free user account (Argon2id), personal workspace, Organization Admin role, and verification token.' },
  { method: 'POST', path: '/api/v1/auth/verify-email', summary: 'Redeem single-use SHA-256 hashed email verification token.' },
  { method: 'POST', path: '/api/v1/auth/login', summary: 'Verify Argon2id password + email verification, return in-memory HS256 access token & set HttpOnly refresh cookie.' },
  { method: 'POST', path: '/api/v1/auth/refresh', summary: 'CSRF-protected refresh rotation; revokes entire session family if replay is detected.' },
  { method: 'POST', path: '/api/v1/auth/logout', summary: 'CSRF-protected server-side session revocation and HttpOnly cookie clearing.' },
  { method: 'POST', path: '/api/v1/auth/forgot-password', summary: 'Issue single-use hashed password reset token with non-enumerating 200 response.' },
  { method: 'POST', path: '/api/v1/auth/reset-password', summary: 'Validate reset token, update Argon2id hash, and revoke all existing refresh sessions.' },
  { method: 'GET', path: '/api/v1/auth/me', summary: 'Return authenticated user profile and server-verified organization memberships.' },
];

export const DocsPage: React.FC = () => {
  const [tab, setTab] = useState<DocTab>('architecture');
  const { navigate } = useRouter();

  const tabs: Array<{ id: DocTab; label: string }> = [
    { id: 'architecture', label: 'Architecture' },
    { id: 'auth', label: 'Auth & Sessions' },
    { id: 'repository', label: 'Repository Layout' },
    { id: 'roadmap', label: '10-Phase Roadmap' },
    { id: 'parity', label: 'Feature Status' },
    { id: 'debian', label: 'Debian & CGNAT' },
    { id: 'api', label: 'API Service Layer' },
  ];

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-12 lg:py-16">
      <div className="max-w-3xl">
        <p className="text-xs font-mono font-semibold text-orange-600 dark:text-orange-400">
          Technical Documentation · Phase 2 Specification
        </p>
        <h1 className="mt-2 font-display text-3xl sm:text-4xl font-extrabold tracking-tight text-slate-900 dark:text-white">
          MCQUEENLINK TUNNEL Engineering Reference
        </h1>
        <p className="mt-3 text-sm sm:text-base text-slate-600 dark:text-slate-300 leading-relaxed">
          System topology, Go authentication &amp; session security, PostgreSQL migrations, honest
          operational constraints, and deployment guides for Debian Linux and Windows.
        </p>
      </div>

      {/* Tab selector */}
      <div className="mt-8 flex flex-wrap gap-1.5 p-1.5 rounded-xl bg-slate-200/70 dark:bg-[#101829] border border-slate-200 dark:border-slate-800 w-fit">
        {tabs.map((item) => (
          <button
            key={item.id}
            type="button"
            onClick={() => setTab(item.id)}
            className={`px-3.5 py-2 text-xs font-semibold rounded-lg transition-colors cursor-pointer whitespace-nowrap ${
              tab === item.id
                ? 'bg-white dark:bg-[#1A2640] text-slate-900 dark:text-white shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
            }`}
          >
            {item.label}
          </button>
        ))}
      </div>

      <div className="mt-8 space-y-6">
        {tab === 'architecture' && (
          <>
            <TopologyDiagram />
            <Panel className="p-6 space-y-4">
              <h2 className="font-display text-lg font-bold text-slate-900 dark:text-white">
                Architectural Principles &amp; Non-Goals
              </h2>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-6 text-sm text-slate-600 dark:text-slate-300">
                <div className="space-y-2">
                  <h3 className="font-semibold text-slate-900 dark:text-slate-100">Core Goals</h3>
                  <ul className="space-y-1.5">
                    <li>· 100% free public cloud tunnel platform with zero mandatory subscriptions or feature locks.</li>
                    <li>· Outbound QUIC + TLS 1.3 connector transport with certificate &amp; peer identity validation.</li>
                    <li>· Multi-tenant PostgreSQL isolation across users, organizations, roles, sessions, and API tokens.</li>
                    <li>· Clean React + TypeScript frontend connected to a Go 1.22+ stdlib <span className="font-mono text-xs">net/http</span> control server.</li>
                  </ul>
                </div>
                <div className="space-y-2">
                  <h3 className="font-semibold text-slate-900 dark:text-slate-100">Honest Non-Goals</h3>
                  <ul className="space-y-1.5">
                    <li>· Does not copy Cloudflare source code, proprietary protocols, or branding.</li>
                    <li>· Does not claim global anycast CDN, enterprise DDoS mitigation, or edge compute.</li>
                    <li>· Never marks DNS changes or security policies active until backend enforcement exists.</li>
                    <li>· Never exposes private PostgreSQL, Redis, SSH, or Docker sockets to the internet.</li>
                  </ul>
                </div>
              </div>
            </Panel>
          </>
        )}

        {tab === 'auth' && (
          <Panel className="overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <h2 className="font-display text-lg font-bold text-slate-900 dark:text-white">
                  Phase 2 Authentication &amp; Session Contract
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Argon2id password hashes · In-memory HS256 JWT access tokens · HttpOnly rotating refresh cookies (<span className="font-mono">mql_refresh_token</span>) · Migration 002.
                </p>
              </div>
              <Button size="sm" onClick={() => navigate('/register')}>
                Try Registration
              </Button>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-sm">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                    <th className="py-3 px-6">Method</th>
                    <th className="py-3 px-6">Endpoint</th>
                    <th className="py-3 px-6">Behavior &amp; Security Guarantees</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {AUTH_ENDPOINTS.map((ep) => (
                    <tr key={ep.path}>
                      <td className="py-3 px-6 font-mono text-xs font-bold text-orange-600 dark:text-orange-400">
                        {ep.method}
                      </td>
                      <td className="py-3 px-6 font-mono text-xs text-slate-900 dark:text-slate-100 whitespace-nowrap">
                        {ep.path}
                      </td>
                      <td className="py-3 px-6 text-xs text-slate-600 dark:text-slate-300">
                        {ep.summary}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
        )}

        {tab === 'repository' && (
          <Panel className="p-6">
            <h2 className="font-display text-lg font-bold text-slate-900 dark:text-white">
              Repository Structure
            </h2>
            <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-400">
              Directories are populated strictly as each phase is built and verified—never with
              empty placeholder files claiming unbuilt features.
            </p>
            <pre className="mt-4 p-4 rounded-lg bg-slate-950 text-slate-200 text-xs font-mono overflow-x-auto leading-relaxed">
              {REPO_TREE}
            </pre>
          </Panel>
        )}

        {tab === 'roadmap' && (
          <Panel className="overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
              <h2 className="font-display text-lg font-bold text-slate-900 dark:text-white">
                10-Phase Development Roadmap
              </h2>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-sm">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                    <th className="py-3 px-6">Phase</th>
                    <th className="py-3 px-6">Deliverables</th>
                    <th className="py-3 px-6 text-right">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {ROADMAP_ROWS.map((row) => (
                    <tr key={row.phase}>
                      <td className="py-3.5 px-6 font-mono text-xs font-semibold text-orange-600 dark:text-orange-400 whitespace-nowrap">
                        {row.phase}
                      </td>
                      <td className="py-3.5 px-6 text-slate-700 dark:text-slate-200">{row.scope}</td>
                      <td className="py-3.5 px-6 text-right font-mono text-xs text-cyan-700 dark:text-cyan-400 whitespace-nowrap">
                        {row.status}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
        )}

        {tab === 'parity' && (
          <Panel className="p-6 space-y-4">
            <h2 className="font-display text-lg font-bold text-slate-900 dark:text-white">
              Feature Completion Snapshot (Phase 2)
            </h2>
            <p className="text-sm text-slate-600 dark:text-slate-400">
              Mirrors <span className="font-mono text-xs">FEATURE_STATUS.md</span> in the repository root.
            </p>
            <div className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
              {[
                ['Public Website (Home, Features, How It Works, Downloads, Security, Fair Use, Docs, Status, Contact)', 'Implemented (Phase 1–2)'],
                ['Customer Auth (Register, Verify Email, Login, Refresh Rotation, Logout, Forgot/Reset Password, /me)', 'Implemented (Phase 2 Go + UI)'],
                ['PostgreSQL Migrations 001 & 002 (Users, Orgs, Memberships, Refresh Sessions, Reset/Verify Tokens, Tunnels)', 'Implemented (Phase 2)'],
                ['Control Plane REST + WebSocket APIs (Organizations, Tunnels, Connectors, Domains, Analytics, Logs)', 'Implemented (Phase 2 Go API)'],
                ['Dashboard Console & Protected Routes (Live Backend Auth + Clearly Separated Demo Fallback)', 'Implemented (Phase 2)'],
                ['Live QUIC / TLS 1.3 Tunnel Engine & Debian/Windows Agent Binaries', 'Pending Phase 7'],
                ['Real External DNS Provider Sync & Automated Public TLS', 'Pending Phase 6'],
              ].map(([feature, status]) => (
                <div key={feature} className="py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <span className="text-slate-800 dark:text-slate-200">{feature}</span>
                  <span className="font-mono text-xs text-cyan-700 dark:text-cyan-400 whitespace-nowrap">
                    {status}
                  </span>
                </div>
              ))}
            </div>
          </Panel>
        )}

        {tab === 'debian' && (
          <Panel className="p-6 space-y-5">
            <h2 className="font-display text-lg font-bold text-slate-900 dark:text-white">
              Debian Linux Server Setup &amp; CGNAT Reachability Constraint
            </h2>
            <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
              Owning a domain name alone does not make a home server reachable from the public
              internet. Confirm one of these three network paths before enabling public ingress:
            </p>
            <ul className="space-y-2 text-sm text-slate-700 dark:text-slate-300">
              <li>1. A reachable public IPv4 address on your router with explicit port forwarding (443/TCP + QUIC UDP port).</li>
              <li>2. Publicly routable IPv6 with AAAA records and firewall allow rules to the ingress host.</li>
              <li>3. If your ISP uses CGNAT without public IPv6, deploy the Phase 9 <span className="font-mono text-xs">mcqueenlink-relay</span> binary on an external VPS so your local connector dials outbound.</li>
            </ul>
            <div>
              <p className="text-xs font-semibold text-slate-800 dark:text-slate-200 mb-2">
                Running the Phase 2 Go Control API &amp; Migrations on Debian Linux
              </p>
              <pre className="p-4 rounded-lg bg-slate-950 text-slate-200 text-xs font-mono overflow-x-auto leading-relaxed">
{`# 1. Start PostgreSQL 16 and configure .env from .env.example
cp .env.example .env

# 2. Apply migrations 001 and 002 (and verify Go test suite)
cd backend
go mod tidy
go test -v -race ./...
go run ./cmd/server --migrate-up

# 3. Launch Go control server (:8080) and point Vite frontend via VITE_API_BASE_URL=http://127.0.0.1:8080
go run ./cmd/server`}
              </pre>
            </div>
          </Panel>
        )}

        {tab === 'api' && (
          <Panel className="overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <h2 className="font-display text-lg font-bold text-slate-900 dark:text-white">
                  Control Plane REST &amp; WebSocket API Reference
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Versioned HTTP JSON and WebSocket endpoints served by the MCQUEENLINK Go control plane.
                </p>
              </div>
              <Button size="sm" variant="secondary" onClick={() => navigate('/app/api-tokens')}>
                Manage API Tokens
              </Button>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-sm">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                    <th className="py-3 px-6">Service Module</th>
                    <th className="py-3 px-6">REST / WS Endpoint</th>
                    <th className="py-3 px-6">Backend Phase</th>
                    <th className="py-3 px-6 text-right">Current Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {API_SERVICE_CATALOG.map((svc) => (
                    <tr key={svc.name}>
                      <td className="py-3 px-6 font-mono text-xs font-semibold text-orange-600 dark:text-orange-400">
                        {svc.name}
                      </td>
                      <td className="py-3 px-6 font-mono text-xs text-slate-700 dark:text-slate-300">
                        {svc.endpoint}
                      </td>
                      <td className="py-3 px-6 text-xs text-slate-600 dark:text-slate-400">
                        {svc.phase}
                      </td>
                      <td className="py-3 px-6 text-right font-mono text-xs text-cyan-700 dark:text-cyan-400">
                        {svc.status}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
        )}
      </div>
    </div>
  );
};
