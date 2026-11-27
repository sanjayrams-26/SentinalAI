# ⬡ SentinelX AI — Autonomous Cyber Defense Platform

<p align="center">
  <img src="https://img.shields.io/badge/AI-Powered-00D4FF?style=for-the-badge&logo=openai&logoColor=white" />
  <img src="https://img.shields.io/badge/Agents-10-00E676?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/React-18-61DAFB?style=for-the-badge&logo=react&logoColor=black" />
  <img src="https://img.shields.io/badge/FastAPI-Backend-009688?style=for-the-badge&logo=fastapi&logoColor=white" />
  <img src="https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge" />
</p>

<h3 align="center">10 AI Agents. One Intelligent Cybersecurity Workforce.</h3>

<p align="center">
  An autonomous, multi-agent cybersecurity platform designed to simulate a modern Security Operations Center (SOC), detect potential threats, investigate suspicious activities, coordinate incident response, and generate intelligent security reports.
</p>

<p align="center">
  <strong>Detect • Analyze • Investigate • Respond • Protect</strong>
</p>

---

## 📌 Table of Contents

- [Overview](#-overview)
- [Why SentinelX AI?](#-why-sentinelx-ai)
- [Key Features](#-key-features)
- [Platform Preview](#-platform-preview)
- [Technology Stack](#-technology-stack)
- [System Architecture](#-system-architecture)
- [The 10 AI Agents](#-the-10-ai-agents)
- [Platform Modules](#-platform-modules)
- [Project Structure](#-project-structure)
- [Getting Started](#-getting-started)
- [API Reference](#-api-reference)
- [Agent Communication](#-agent-communication)
- [Future Enhancements](#-future-enhancements)
- [Security Disclaimer](#-security-disclaimer)
- [Contributing](#-contributing)
- [License](#-license)

---

## 🚀 Overview

**SentinelX AI** is a simulated, autonomous multi-agent cybersecurity platform that brings together ten specialized AI agents into one centralized security operations environment.

Traditional security monitoring systems often require security analysts to manually investigate alerts, correlate events, identify vulnerabilities, and coordinate incident responses.

SentinelX AI explores a different approach.

It uses a collaborative agent architecture where specialized agents independently monitor simulated security activities and communicate through a shared asynchronous message bus.

When suspicious activities are detected, the platform can:

- Identify suspicious network activities.
- Analyze potential malware indicators.
- Investigate phishing attempts.
- Detect unusual insider activities.
- Identify simulated vulnerabilities.
- Coordinate incident response workflows.
- Reconstruct attack timelines.
- Monitor compliance requirements.
- Generate executive-level security reports.

All agent activities are presented through a real-time React dashboard powered by a FastAPI backend.

### Our Vision

To demonstrate how autonomous multi-agent systems can transform cybersecurity operations by combining intelligent monitoring, collaborative investigation, and centralized security intelligence.

---

## 🎯 Why SentinelX AI?

| Traditional Security Operations | SentinelX AI Approach |
|---|---|
| Separate security monitoring tools | Unified security dashboard |
| Manual alert investigation | Collaborative agent investigation |
| Fragmented security information | Centralized message bus |
| Manual incident tracking | Automated incident lifecycle simulation |
| Manual compliance review | Continuous simulated compliance monitoring |
| Time-consuming reporting | Automated executive reporting |

**The goal:** Build an intelligent cybersecurity workforce where specialized agents work together instead of operating in isolation.

---

## ✨ Key Features

### 🧠 Multi-Agent Intelligence
- 10 specialized cybersecurity agents.
- Independent agent execution.
- Asynchronous communication.
- Reactive agent coordination.
- Confidence-based detection reporting.

### 🛡️ Threat Intelligence
- Brute-force attack detection.
- SQL injection pattern identification.
- Port scanning detection.
- DDoS activity simulation.
- Malware classification.
- Phishing investigation.
- Insider threat monitoring.

### ⚡ Incident Response
- Centralized incident tracking.
- Severity-based prioritization.
- Automated response workflow simulation.
- Incident lifecycle management.
- Forensic investigation support.

### 📊 Real-Time SOC Dashboard
- Live KPI monitoring.
- Threat activity timeline.
- Agent performance monitoring.
- Severity-based event classification.
- Real-time WebSocket updates.

### 📋 Compliance & Risk Management
- ISO 27001 monitoring.
- GDPR compliance indicators.
- NIST Cybersecurity Framework.
- SOC 2.
- PCI-DSS.
- HIPAA.

### 📑 Executive Intelligence
- Overall security risk score.
- Threat coverage metrics.
- Response rate indicators.
- Detection speed metrics.
- Executive recommendations.

---

## 🖥️ Platform Preview

SentinelX AI provides a centralized cybersecurity dashboard with multiple dedicated monitoring modules.

> Add your actual application screenshots to the `screenshots/` directory and update the image paths below.

### 1. Security Dashboard

The central monitoring interface provides an overview of security events, agent activity, threat severity, and operational metrics.

![SentinelX Dashboard](screenshots/dashboard.png)

### 2. AI Agent Monitoring

Monitor all ten specialized agents, their operational status, confidence scores, and detected events.

![AI Agents](screenshots/agents.png)

### 3. Threat Intelligence

View detected security events with detailed information, timestamps, severity levels, and source agents.

![Threat Monitoring](screenshots/threats.png)

### 4. Incident Management

Track security incidents through their lifecycle, from initial detection to resolution.

![Incident Management](screenshots/incidents.png)

### 5. Compliance Monitoring

Visualize compliance posture across security frameworks with scorecards and radar charts.

![Compliance Dashboard](screenshots/compliance.png)

### 6. Executive Reports

Analyze overall security risks, agent performance, and executive recommendations.

![Executive Reports](screenshots/reports.png)

---

## 🧰 Technology Stack

### Frontend

| Technology | Purpose |
|---|---|
| React 18 | Component-based UI |
| Vite | Development server and build tool |
| TypeScript | Type safety |
| Zustand | Global state management |
| Recharts | Data visualization |
| React Router v6 | Client-side routing |
| Lucide React | Interface icons |
| Vanilla CSS | Cybersecurity-themed interface |

### Backend

| Technology | Purpose |
|---|---|
| Python 3.11+ | Backend runtime |
| FastAPI | REST API and WebSocket server |
| Uvicorn | ASGI server |
| Pydantic v2 | Data validation |
| asyncio | Concurrent agent execution |

### Communication

| Technology | Purpose |
|---|---|
| REST API | Frontend-backend communication |
| WebSocket | Real-time event broadcasting |
| Async Pub/Sub | Agent-to-agent communication |
| JSON | Structured event exchange |

---

## 🏗️ System Architecture

SentinelX AI follows a modular, event-driven, multi-agent architecture.

```text
                 ┌───────────────────────────┐
                 │       REACT FRONTEND      │
                 │                           │
                 │  Dashboard | Agents       │
                 │  Threats   | Incidents    │
                 │  Network   | Compliance   │
                 │  Reports   | Settings     │
                 │                           │
                 │      ZUSTAND STORE        │
                 └─────────────┬─────────────┘
                               │
                     REST API + WEBSOCKET
                               │
                 ┌─────────────▼─────────────┐
                 │      FASTAPI BACKEND      │
                 │                           │
                 │   WebSocket Broadcast     │
                 │        Message Bus        │
                 │                           │
                 │    AGENT ORCHESTRATOR     │
                 └─────────────┬─────────────┘
                               │
           ┌───────────────────┼───────────────────┐
           │                   │                   │
     ┌─────▼─────┐       ┌─────▼─────┐       ┌─────▼─────┐
     │  AGENT 1  │       │  AGENT 2  │       │  AGENT 3  │
     │  Threat   │       │  Malware  │       │  Network  │
     │ Detection │       │ Analysis  │       │ Monitoring│
     └───────────┘       └───────────┘       └───────────┘
           │                   │                   │
           └───────────────────┼───────────────────┘
                               │
                     ┌─────────▼─────────┐
                     │  AGENTS 4 TO 10   │
                     │                   │
                     │ Phishing          │
                     │ Insider Threat    │
                     │ Vulnerability     │
                     │ Incident Response │
                     │ Digital Forensics │
                     │ Compliance        │
                     │ Executive Report  │
                     └───────────────────┘
```

### Architecture Highlights

- **Modular design:** Each agent performs a specialized cybersecurity function.
- **Concurrent execution:** Agents run asynchronously using Python asyncio.
- **Event-driven communication:** Agents exchange findings through a shared message bus.
- **Real-time updates:** WebSockets broadcast security events to the frontend.
- **Centralized state:** Zustand manages dashboard information.

---

## 🤖 The 10 AI Agents

SentinelX AI consists of ten specialized cybersecurity agents.

| # | Agent | Primary Responsibility |
|---|---|---|
| 01 | Threat Detection Agent | Detects brute-force attempts, SQL injection patterns, port scans, and privilege escalation |
| 02 | Malware Analysis Agent | Classifies simulated malicious files using hashes and file characteristics |
| 03 | Network Monitoring Agent | Identifies DDoS patterns, lateral movement, C2 indicators, and traffic anomalies |
| 04 | Phishing Investigation Agent | Investigates suspicious emails, malicious URLs, and credential harvesting |
| 05 | Insider Threat Agent | Identifies unusual employee activities and potential policy violations |
| 06 | Vulnerability Scanner Agent | Monitors simulated CVEs, misconfigurations, outdated software, and open ports |
| 07 | Incident Response Agent | Coordinates simulated isolation, firewall, and credential-revocation responses |
| 08 | Digital Forensics Agent | Reconstructs attack timelines and investigates persistence indicators |
| 09 | Compliance Audit Agent | Evaluates security controls against compliance frameworks |
| 10 | Executive Report Agent | Generates risk scores, security summaries, and recommendations |

### Agent Execution Model

**Periodic Agents:** Agents 1–6 and Agent 9 operate at configurable time intervals.

**Reactive Agents:** Agents 7 and 8 respond to high- and critical-severity events broadcast by other agents.

**Reporting Agent:** Agent 10 periodically evaluates collected security information and generates executive summaries.

---

## 📊 Platform Modules

### 1. Dashboard
- Total security event counters.
- Critical, high, and medium severity indicators.
- Threat activity area chart.
- Agent event distribution.
- Live security event feed.
- Agent operational status.

### 2. Agents
- Ten specialized agent cards.
- Agent confidence scores.
- Event counts.
- Activity indicators.
- Last detected event information.

### 3. Threats
- Severity-based event summaries.
- Security event table.
- Event timestamps.
- Source agent information.
- Event descriptions and classifications.

### 4. Incidents
- Incident identification.
- Detection and analysis tracking.
- Response workflow.
- Resolution status.
- Severity-based prioritization.

### 5. Network
- Traffic anomaly visualization.
- Network activity monitoring.
- Subnet traffic distribution.
- Network-related security events.

### 6. Compliance
- ISO 27001.
- GDPR.
- NIST CSF.
- SOC 2.
- PCI-DSS.
- HIPAA.
- Compliance radar visualization.
- Security violation tracking.

### 7. Reports
- Overall risk score.
- Executive recommendations.
- Top active agents.
- Threat coverage.
- Response rate.
- Detection speed.
- Severity distribution.

### 8. Settings
- Agent configuration.
- Scan interval information.
- Agent status.
- Notification thresholds.
- Backend connection details.
- WebSocket endpoint information.

---

## 📁 Project Structure

```text
SentinelX/
│
├── main.py
├── requirements.txt
│
├── core/
│   ├── base_agent.py
│   ├── message_bus.py
│   └── orchestrator.py
│
├── agents/
│   ├── threat_detection.py
│   ├── malware_analysis.py
│   ├── network_monitoring.py
│   ├── phishing_investigation.py
│   ├── insider_threat.py
│   ├── vulnerability_scanner.py
│   ├── incident_response.py
│   ├── digital_forensics.py
│   ├── compliance_audit.py
│   └── executive_report.py
│
├── api/
│   └── server.py
│
└── frontend/
    ├── index.html
    ├── package.json
    ├── vite.config.ts
    ├── tsconfig.json
    │
    └── src/
        ├── main.tsx
        ├── App.tsx
        ├── index.css
        │
        ├── types/
        │   └── index.ts
        │
        ├── store/
        │   └── index.ts
        │
        ├── hooks/
        │   └── useWebSocket.ts
        │
        ├── components/
        │   ├── Sidebar.tsx
        │   └── Topbar.tsx
        │
        └── pages/
            ├── Dashboard.tsx
            ├── Agents.tsx
            ├── Threats.tsx
            ├── Incidents.tsx
            ├── Network.tsx
            ├── Compliance.tsx
            ├── Reports.tsx
            └── Settings.tsx
```

---

## ⚙️ Getting Started

Follow these instructions to run SentinelX AI locally.

### Prerequisites

Make sure the following tools are installed:

- Python 3.11 or higher
- Node.js 18 or higher
- npm 9 or higher
- Git

### Step 1: Clone the Repository

```bash
git clone https://github.com/sanjayrams-26/SentinalAI.git
```

Navigate into the project directory:

```bash
cd SentinalAI
```

If your source files are inside a nested `SentinelX-main` directory, navigate into that directory before running the backend and frontend commands.

### Step 2: Set Up the Backend

Create a Python virtual environment:

```bash
python -m venv venv
```

Activate it on Windows:

```powershell
venv\Scripts\activate
```

Activate it on Linux/macOS:

```bash
source venv/bin/activate
```

Install the required dependencies:

```bash
pip install -r requirements.txt
```

Start the backend:

```bash
uvicorn main:app --reload --port 8000
```

Backend URL:

```text
http://localhost:8000
```

Interactive API documentation:

```text
http://localhost:8000/docs
```

### Step 3: Set Up the Frontend

Open another terminal:

```bash
cd frontend
```

Install dependencies:

```bash
npm install
```

Start the Vite development server:

```bash
npm run dev
```

Frontend URL:

```text
http://localhost:5173
```

### Step 4: Access SentinelX AI

Open your browser:

```text
http://localhost:5173
```

The frontend communicates with the backend using REST APIs and WebSockets.

**Important:** Keep both backend and frontend terminals running while using the platform.

---

## 🔌 API Reference

SentinelX AI exposes REST API endpoints and a WebSocket connection.

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/agents` | Retrieve agent statuses and event counts |
| GET | `/api/findings` | Retrieve the latest 100 security findings |
| WS | `/ws` | Receive real-time security event updates |
| GET | `/docs` | Open interactive Swagger API documentation |

### WebSocket Communication

Endpoint:

```text
ws://localhost:8000/ws
```

The WebSocket connection broadcasts security events to connected frontend clients.

---

## 🔄 Agent Communication

All agents communicate through a shared asynchronous publish/subscribe system called `MessageBus`.

### How It Works

1. An agent detects a simulated security event.
2. The agent creates a structured message.
3. The message bus distributes the event to subscribers.
4. Reactive agents process relevant high- or critical-severity events.
5. The backend broadcasts the findings through WebSockets.
6. The frontend updates the dashboard in real time.

### Agent Message Structure

```json
{
  "id": "uuid",
  "source_agent": "ThreatDetectionAgent",
  "target_agent": null,
  "event_type": "brute_force_detected",
  "payload": {
    "detail": "Suspicious login activity detected",
    "source": "IDS/IPS"
  },
  "severity": "high",
  "timestamp": "2024-01-01T00:00:00"
}
```

Severity levels:

- `low`
- `medium`
- `high`
- `critical`

A `null` target agent indicates a broadcast message.

---

## 🔮 Future Enhancements

The following improvements can extend SentinelX AI into a more advanced cybersecurity platform:

- [ ] Integration with real SIEM platforms.
- [ ] Live threat intelligence feeds.
- [ ] Advanced LLM-powered threat investigation.
- [ ] Integration with MITRE ATT&CK knowledge base.
- [ ] Automated security incident prioritization.
- [ ] Historical threat analytics.
- [ ] Role-based access control.
- [ ] Database persistence for security events.
- [ ] Email and notification integrations.
- [ ] Advanced anomaly detection using machine learning.
- [ ] Containerized deployment using Docker.
- [ ] Cloud deployment and scalability.

---

## 🔐 Security Disclaimer

**SentinelX AI is an educational and demonstration platform.**

The current implementation uses simulated cybersecurity events and synthetic security data to demonstrate multi-agent SOC workflows.

It does not perform real-world network scanning, execute malware, access production systems, or guarantee actual threat prevention.

Any incident response actions shown in the dashboard are simulated demonstrations, not production security controls.

Do not use this platform as a replacement for professional cybersecurity infrastructure or operational security monitoring.

---

## 🤝 Contributing

Contributions, suggestions, and improvements are welcome!

If you would like to contribute:

1. Fork this repository.
2. Create a feature branch.
3. Implement your changes.
4. Commit your updates.
5. Push your branch.
6. Submit a Pull Request.

```bash
git checkout -b feature/your-feature
git add .
git commit -m "Add your feature"
git push origin feature/your-feature
```

---

## 👨‍💻 Project Information

**Project:** SentinelX AI — Autonomous Cyber Defense Platform

**Category:** Artificial Intelligence | Cybersecurity | Multi-Agent Systems

**Architecture:** Event-Driven Multi-Agent System

**Frontend:** React + TypeScript

**Backend:** Python + FastAPI

**Communication:** REST API + WebSocket + Async Pub/Sub

**Repository:** https://github.com/sanjayrams-26/SentinalAI

---

## 📜 License

This project is licensed under the MIT License.

You are free to use, modify, and distribute this project in accordance with the license terms.

---

<p align="center">
  <strong>⬡ SENTINELX AI</strong>
</p>

<p align="center">
  <i>Intelligence That Detects. Agents That Collaborate. Security That Evolves.</i>
</p>

<p align="center">
  Built to explore the future of autonomous cybersecurity operations.
</p>
