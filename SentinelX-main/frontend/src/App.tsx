import { BrowserRouter, Routes, Route } from 'react-router-dom'
import Sidebar from './components/Sidebar'
import Dashboard from './pages/Dashboard'
import Agents from './pages/Agents'
import Threats from './pages/Threats'
import Incidents from './pages/Incidents'
import Network from './pages/Network'
import Compliance from './pages/Compliance'
import Reports from './pages/Reports'
import Settings from './pages/Settings'
import { useWebSocket } from './hooks/useWebSocket'

function App() {
  useWebSocket()

  return (
    <BrowserRouter>
      <div className="scanline" />
      <div className="layout">
        <Sidebar />
        <main className="main">
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/agents" element={<Agents />} />
            <Route path="/threats" element={<Threats />} />
            <Route path="/incidents" element={<Incidents />} />
            <Route path="/network" element={<Network />} />
            <Route path="/compliance" element={<Compliance />} />
            <Route path="/reports" element={<Reports />} />
            <Route path="/settings" element={<Settings />} />
          </Routes>
        </main>
      </div>
    </BrowserRouter>
  )
}

export default App
