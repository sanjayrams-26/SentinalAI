import { NavLink } from 'react-router-dom'
import {
  LayoutDashboard, Bot, AlertTriangle, Siren,
  Network, ShieldCheck, FileText, Settings
} from 'lucide-react'
import { useStore } from '../store'

const NAV = [
  { to: '/', icon: LayoutDashboard, label: 'Dashboard' },
  { to: '/agents', icon: Bot, label: 'Agents' },
  { to: '/threats', icon: AlertTriangle, label: 'Threats' },
  { to: '/incidents', icon: Siren, label: 'Incidents' },
  { to: '/network', icon: Network, label: 'Network' },
  { to: '/compliance', icon: ShieldCheck, label: 'Compliance' },
  { to: '/reports', icon: FileText, label: 'Reports' },
  { to: '/settings', icon: Settings, label: 'Settings' },
]

export default function Sidebar() {
  const connected = useStore((s) => s.connected)

  return (
    <aside className="sidebar">
      <div className="sidebar-logo">
        <h1>⬡ SENTINELX</h1>
        <p>Autonomous Cyber Defense</p>
      </div>
      <nav className="sidebar-nav">
        {NAV.map(({ to, icon: Icon, label }) => (
          <NavLink
            key={to}
            to={to}
            end={to === '/'}
            className={({ isActive }) => `nav-item${isActive ? ' active' : ''}`}
          >
            <Icon size={16} />
            {label}
          </NavLink>
        ))}
      </nav>
      <div className="sidebar-footer">
        <div className="ws-status">
          <div className={`ws-dot${connected ? ' connected' : ''}`} />
          {connected ? 'Live Feed Active' : 'Connecting...'}
        </div>
      </div>
    </aside>
  )
}
