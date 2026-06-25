import { useEffect, useMemo, useState } from 'react';
import { Filter, RefreshCw, Search } from 'lucide-react';
import api from '../utils/api';
import './ModulePages.css';

type Flow = {
  id: number;
  src_ip: string;
  dst_ip: string;
  src_port: number | null;
  dst_port: number | null;
  protocol: string;
  packets: number;
  bytes: number;
  duration: number;
  timestamp: string;
};

const Flows = () => {
  const [flows, setFlows] = useState<Flow[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [protocol, setProtocol] = useState('all');
  const [sourceIp, setSourceIp] = useState('');
  const [destinationIp, setDestinationIp] = useState('');
  const [timeRange, setTimeRange] = useState('');
  const [search, setSearch] = useState('');

  const loadFlows = async () => {
    setLoading(true);
    setError('');
    try {
      const response = await api.get('/flows', {
        params: {
          protocol,
          source_ip: sourceIp,
          destination_ip: destinationIp,
          time_range: timeRange,
        },
      });
      setFlows(response.data.flows ?? []);
    } catch {
      setError('Unable to load flow logs.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadFlows();
  }, []);

  const filtered = useMemo(() => {
    const value = search.toLowerCase();
    return flows.filter(flow =>
      [flow.src_ip, flow.dst_ip, flow.protocol].some(item => String(item).toLowerCase().includes(value))
    );
  }, [flows, search]);

  return (
    <div className="module-page">
      <div className="module-header glass-panel">
        <div>
          <h2>Network Flow Logs</h2>
          <p>Raw telemetry captured by the agent and stored in PostgreSQL.</p>
        </div>
        <div className="module-actions stacked">
          <div className="search-box">
            <Search size={16} />
            <input value={search} onChange={e => setSearch(e.target.value)} placeholder="Search flows" />
          </div>
          <div className="filter-row">
            <select value={protocol} onChange={e => setProtocol(e.target.value)}>
              <option value="all">All Protocols</option>
              <option value="TCP">TCP</option>
              <option value="UDP">UDP</option>
              <option value="OTHER">OTHER</option>
            </select>
            <select value={timeRange} onChange={e => setTimeRange(e.target.value)}>
              <option value="">Any Time</option>
              <option value="15m">Last 15m</option>
              <option value="1h">Last 1h</option>
              <option value="6h">Last 6h</option>
              <option value="24h">Last 24h</option>
            </select>
            <input value={sourceIp} onChange={e => setSourceIp(e.target.value)} placeholder="Source IP" />
            <input value={destinationIp} onChange={e => setDestinationIp(e.target.value)} placeholder="Destination IP" />
            <button className="module-btn" type="button" onClick={loadFlows}>
              <Filter size={16} />
              Apply Filters
            </button>
            <button className="module-btn" type="button" onClick={loadFlows}>
              <RefreshCw size={16} />
              Refresh
            </button>
          </div>
        </div>
      </div>

      {error && <div className="module-error">{error}</div>}

      <div className="glass-panel module-table-wrap">
        <table className="module-table">
          <thead>
            <tr>
              <th>Source IP</th>
              <th>Destination IP</th>
              <th>Source Port</th>
              <th>Destination Port</th>
              <th>Protocol</th>
              <th>Packet Count</th>
              <th>Bytes Transferred</th>
              <th>Flow Duration</th>
              <th>Timestamp</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={9} className="empty-state">Loading flows...</td></tr>
            ) : filtered.length ? (
              filtered.map(flow => (
                <tr key={flow.id}>
                  <td>{flow.src_ip}</td>
                  <td>{flow.dst_ip}</td>
                  <td>{flow.src_port ?? '—'}</td>
                  <td>{flow.dst_port ?? '—'}</td>
                  <td>{flow.protocol}</td>
                  <td>{flow.packets}</td>
                  <td>{flow.bytes}</td>
                  <td>{flow.duration.toFixed(2)}s</td>
                  <td>{new Date(flow.timestamp).toLocaleString()}</td>
                </tr>
              ))
            ) : (
              <tr><td colSpan={9} className="empty-state">No flow logs found.</td></tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};

export default Flows;
