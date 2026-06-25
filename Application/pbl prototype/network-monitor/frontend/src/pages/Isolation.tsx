import { useEffect, useState } from 'react';
import { ShieldAlert, ShieldCheck, RefreshCw } from 'lucide-react';
import api from '../utils/api';
import './ModulePages.css';

type SuspiciousDevice = {
  id: number;
  name: string;
  ip: string;
  mac: string;
  vendor: string;
  risk_score: number;
  status: string;
  last_seen: string;
};

const Isolation = () => {
  const [devices, setDevices] = useState<SuspiciousDevice[]>([]);
  const [loading, setLoading] = useState(true);
  const [message, setMessage] = useState('');

  const loadDevices = async () => {
    setLoading(true);
    setMessage('');
    try {
      const response = await api.get('/security/suspicious-devices');
      setDevices(response.data.devices ?? []);
    } catch {
      setMessage('Unable to load suspicious devices.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadDevices();
  }, []);

  const sendIsolation = async (ip: string, action: 'isolate' | 'release') => {
    setMessage('');
    try {
      await api.post(action === 'isolate' ? '/security/isolate' : '/security/release', { ip });
      setMessage(`Device ${action} request sent.`);
      loadDevices();
    } catch {
      setMessage('Failed to send isolation command.');
    }
  };

  return (
    <div className="module-page">
      <div className="module-header glass-panel">
        <div>
          <h2>Isolation Control</h2>
          <p>Flagged devices that can be isolated or released by administrators.</p>
        </div>
        <button className="module-btn" type="button" onClick={loadDevices}>
          <RefreshCw size={16} />
          Refresh
        </button>
      </div>

      {message && <div className="module-error success">{message}</div>}

      <div className="glass-panel module-table-wrap">
        <table className="module-table">
          <thead>
            <tr>
              <th>Device Name</th>
              <th>IP Address</th>
              <th>Risk Score</th>
              <th>Status</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={5} className="empty-state">Loading suspicious devices...</td></tr>
            ) : devices.length ? (
              devices.map(device => (
                <tr key={device.id}>
                  <td>{device.name || 'Unknown Device'}</td>
                  <td>{device.ip}</td>
                  <td>{device.risk_score.toFixed(2)}</td>
                  <td>
                    <span className={`status-pill-inline ${device.status}`}>{device.status}</span>
                  </td>
                  <td>
                    <div className="row-actions">
                      <button className="mini-btn danger" type="button" onClick={() => sendIsolation(device.ip, 'isolate')}>
                        <ShieldAlert size={14} /> Isolate Device
                      </button>
                      <button className="mini-btn" type="button" onClick={() => sendIsolation(device.ip, 'release')}>
                        <ShieldCheck size={14} /> Release Device
                      </button>
                    </div>
                  </td>
                </tr>
              ))
            ) : (
              <tr><td colSpan={5} className="empty-state">No suspicious devices found.</td></tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};

export default Isolation;
