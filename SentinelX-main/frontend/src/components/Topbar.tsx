import { useStore } from '../store'

interface Props {
  title: string
  subtitle: string
}

export default function Topbar({ title, subtitle }: Props) {
  const messages = useStore((s) => s.messages)
  const latest = messages[0]

  return (
    <header className="topbar">
      <div>
        <div className="topbar-title">{title}</div>
        <div className="topbar-sub">{subtitle}</div>
      </div>
      <div className="topbar-right">
        {latest && (
          <div className="threat-ticker">
            ⚡ {latest.source_agent.replace('Agent', '')} → {latest.event_type.replace(/_/g, ' ')}
          </div>
        )}
      </div>
    </header>
  )
}
