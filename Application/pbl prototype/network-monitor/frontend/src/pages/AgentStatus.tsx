import { useEffect, useState } from 'react';
import { Bot, Clock, Layers, Radio, RefreshCw, Server, Wifi } from 'lucide-react';
import api from '../utils/api';
import './ModulePages.css';
import './AgentStatus.css';

type AgentStatus = {
  agent_status: string;
  backend_connection: string;
  monitoring_interface: string;
  devices_detected: number;
  flows_sent: number;
  last_heartbeat: string | null;
};

const titleCase = (value: string) =>
  value
    .replace(/_/g, ' ')
    .split(' ')
    .filter(Boolean)
    .map(part => part.charAt(0).toUpperCase() + part.slice(1).toLowerCase())
    .join(' ');

const formatInterface = (iface?: string) => {
  if (!iface || iface === 'not_reported' || iface === 'unknown') return 'Wi-Fi';
  if (iface.startsWith('\\Device\\NPF_')) return 'Wi-Fi';
  return iface;
};

const AgentStatusPage = () => {
  const [status, setStatus] = useState<AgentStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadStatus = async () => {
    setLoading(true);
    setError('');
    try {
      const response = await api.get('/agent/status');
      setStatus(response.data);
    } catch {
      setError('Unable to load agent status.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadStatus();
    const interval = window.setInterval(loadStatus, 10000);
    return () => window.clearInterval(interval);
  }, []);

  const isRunning = (status?.agent_status || '').toLowerCase() === 'running';
  const isConnected = (status?.backend_connection || '').toLowerCase() === 'connected';

  return (
    <div className="module-page agent-page">
      {/* Clean Header */}
      <div className="module-header glass-panel">
        <div>
          <h2>Agent Status</h2>
          <p>Monitoring health and ingestion telemetry for the network agent.</p>
        </div>
        <button
          className="module-btn"
          type="button"
          onClick={loadStatus}
          disabled={loading}
          title="Refresh agent status"
        >
          <RefreshCw size={14} className={loading ? 'loading-spinner-simple' : ''} />
          <span>Refresh</span>
        </button>
      </div>

      {error && <div className="module-error">{error}</div>}

      {/* Balanced 3x2 Grid for the 6 Core Metrics */}
      <div className="agent-grid">
        {/* 1. Agent Status */}
        <div className="agent-card">
          <div className="agent-card-label">
            <Bot size={19} />
            <span>Agent Status</span>
          </div>
          <div className="agent-card-value">
            {loading ? (
              <span style={{ color: '#64748b', fontSize: '0.9rem' }}>Loading...</span>
            ) : (
              <span className={`status-pill-inline ${isRunning ? 'safe' : 'suspicious'}`}>
                {status?.agent_status ? titleCase(status.agent_status) : '—'}
              </span>
            )}
          </div>
        </div>

        {/* 2. Backend Connection */}
        <div className="agent-card">
          <div className="agent-card-label">
            <Radio size={19} />
            <span>Backend Connection</span>
          </div>
          <div className="agent-card-value">
            {loading ? (
              <span style={{ color: '#64748b', fontSize: '0.9rem' }}>Loading...</span>
            ) : (
              <span className={`status-pill-inline ${isConnected ? 'safe' : 'suspicious'}`}>
                {status?.backend_connection ? titleCase(status.backend_connection) : '—'}
              </span>
            )}
          </div>
        </div>

        {/* 3. Monitoring Interface */}
        <div className="agent-card">
          <div className="agent-card-label">
            <Wifi size={19} />
            <span>Monitoring Interface</span>
          </div>
          <div className="agent-card-value mono">
            {loading ? (
              <span style={{ color: '#64748b', fontSize: '0.9rem' }}>Loading...</span>
            ) : (
              formatInterface(status?.monitoring_interface)
            )}
          </div>
        </div>

        {/* 4. Devices Detected */}
        <div className="agent-card">
          <div className="agent-card-label">
            <Server size={19} />
            <span>Devices Detected</span>
          </div>
          <div className="agent-card-value">
            {loading ? (
              <span style={{ color: '#64748b', fontSize: '0.9rem' }}>Loading...</span>
            ) : (
              status?.devices_detected?.toLocaleString() ?? '—'
            )}
          </div>
        </div>

        {/* 5. Flows Sent */}
        <div className="agent-card">
          <div className="agent-card-label">
            <Layers size={19} />
            <span>Flows Sent</span>
          </div>
          <div className="agent-card-value">
            {loading ? (
              <span style={{ color: '#64748b', fontSize: '0.9rem' }}>Loading...</span>
            ) : (
              status?.flows_sent?.toLocaleString() ?? '—'
            )}
          </div>
        </div>

        {/* 6. Last Heartbeat */}
        <div className="agent-card">
          <div className="agent-card-label">
            <Clock size={19} />
            <span>Last Heartbeat</span>
          </div>
          <div className="agent-card-value small-text">
            {loading ? (
              <span style={{ color: '#64748b', fontSize: '0.9rem' }}>Loading...</span>
            ) : status?.last_heartbeat ? (
              new Date(status.last_heartbeat).toLocaleString()
            ) : (
              '—'
            )}
          </div>
        </div>
      </div>
    </div>
  );
};

export default AgentStatusPage;
