import { useEffect, useMemo, useState } from 'react';
import {
  ShieldAlert,
  Server,
  Activity,
  ArrowUpRight,
  ArrowDownRight,
  RefreshCw,
  Network,
  Clock3,
} from 'lucide-react';
import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  Title,
  Tooltip,
  Filler,
  Legend,
} from 'chart.js';
import { Line } from 'react-chartjs-2';
import api from '../utils/api';
import './Dashboard.css';

ChartJS.register(
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  Title,
  Tooltip,
  Filler,
  Legend
);

type RecentActivity = {
  id: number;
  src_ip: string | null;
  dst_ip: string | null;
  protocol: string;
  packets: number;
  bytes: number;
  created_at: string;
};

type DashboardSummary = {
  generated_at: string;
  topology: {
    nodes: number;
    links: number;
  };
  traffic: {
    total_logs: number;
  };
  recent_activity: RecentActivity[];
};

type HistoryPoint = {
  label: string;
  nodes: number;
  links: number;
  logs: number;
};

type DashboardCache = {
  summary: DashboardSummary | null;
  history: HistoryPoint[];
  lastUpdated: string;
};

const HISTORY_LIMIT = 12;
const POLL_INTERVAL = 5000;
const DASHBOARD_CACHE_KEY = 'dashboard.live.cache.v1';

const getInitialCache = (): DashboardCache => {
  try {
    const raw = sessionStorage.getItem(DASHBOARD_CACHE_KEY);
    if (!raw) {
      return { summary: null, history: [], lastUpdated: '' };
    }
    const parsed = JSON.parse(raw) as DashboardCache;
    return {
      summary: parsed.summary ?? null,
      history: Array.isArray(parsed.history) ? parsed.history.slice(-HISTORY_LIMIT) : [],
      lastUpdated: parsed.lastUpdated ?? '',
    };
  } catch {
    return { summary: null, history: [], lastUpdated: '' };
  }
};

const saveCache = (cache: DashboardCache) => {
  try {
    sessionStorage.setItem(DASHBOARD_CACHE_KEY, JSON.stringify(cache));
  } catch {
    // Ignore cache write failures and keep dashboard functional.
  }
};

const formatNumber = (value: number) => new Intl.NumberFormat().format(value);

const formatBytes = (value: number) => {
  if (value >= 1_000_000_000) return `${(value / 1_000_000_000).toFixed(1)} GB`;
  if (value >= 1_000_000) return `${(value / 1_000_000).toFixed(1)} MB`;
  if (value >= 1_000) return `${(value / 1_000).toFixed(1)} KB`;
  return `${value} B`;
};

const formatDelta = (current: number, previous: number | null) => {
  if (previous === null) return 'Live snapshot';
  const diff = current - previous;
  if (diff === 0) return 'Stable since last refresh';
  const prefix = diff > 0 ? '+' : '';
  return `${prefix}${diff} since last refresh`;
};

const Dashboard = () => {
  const initialCache = getInitialCache();
  const [summary, setSummary] = useState<DashboardSummary | null>(initialCache.summary);
  const [history, setHistory] = useState<HistoryPoint[]>(initialCache.history);
  const [isLoading, setIsLoading] = useState(initialCache.summary === null);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [error, setError] = useState('');
  const [lastUpdated, setLastUpdated] = useState<string>(initialCache.lastUpdated);
  const [refreshTick, setRefreshTick] = useState(0);

  useEffect(() => {
    let cancelled = false;

    const loadSummary = async () => {
      setIsRefreshing(true);
      setError('');
      try {
        const response = await api.get('/network/summary');
        const data = response.data as DashboardSummary;

        if (cancelled) {
          return;
        }

        const nextLastUpdated = new Date(data.generated_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
        setSummary(data);
        setLastUpdated(nextLastUpdated);
        setHistory(prev => {
          const nextPoint: HistoryPoint = {
            label: new Date(data.generated_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
            nodes: data.topology.nodes,
            links: data.topology.links,
            logs: data.traffic.total_logs,
          };

          const nextHistory = [...prev, nextPoint];
          const compactHistory = nextHistory.slice(-HISTORY_LIMIT);
          saveCache({
            summary: data,
            history: compactHistory,
            lastUpdated: nextLastUpdated,
          });
          return compactHistory;
        });
      } catch (err) {
        console.error('Failed to load dashboard summary', err);
        if (!cancelled) {
          setError('Unable to load live dashboard data right now.');
        }
      } finally {
        if (!cancelled) {
          setIsLoading(false);
          setIsRefreshing(false);
        }
      }
    };

    loadSummary();
    const interval = window.setInterval(loadSummary, POLL_INTERVAL);

    return () => {
      cancelled = true;
      window.clearInterval(interval);
    };
  }, [refreshTick]);

  const nodeTrend = useMemo(() => {
    if (history.length < 2) return null;
    return formatDelta(history[history.length - 1].nodes, history[history.length - 2].nodes);
  }, [history]);

  const linkTrend = useMemo(() => {
    if (history.length < 2) return null;
    return formatDelta(history[history.length - 1].links, history[history.length - 2].links);
  }, [history]);

  const logTrend = useMemo(() => {
    if (history.length < 2) return null;
    return formatDelta(history[history.length - 1].logs, history[history.length - 2].logs);
  }, [history]);

  const chartData = useMemo(() => {
    return {
      labels: history.map(point => point.label),
      datasets: [
        {
          fill: true,
          label: 'Device Count',
          data: history.map(point => point.nodes),
          borderColor: '#06b6d4',
          backgroundColor: 'rgba(6, 182, 212, 0.12)',
          borderWidth: 2,
          pointBackgroundColor: '#0b0f19',
          pointBorderColor: '#06b6d4',
          pointRadius: 4,
          pointHoverRadius: 6,
          tension: 0.4,
        },
        {
          fill: true,
          label: 'Traffic Logs',
          data: history.map(point => point.logs),
          borderColor: '#8b5cf6',
          backgroundColor: 'rgba(139, 92, 246, 0.10)',
          borderWidth: 2,
          pointBackgroundColor: '#0b0f19',
          pointBorderColor: '#8b5cf6',
          pointRadius: 4,
          pointHoverRadius: 6,
          tension: 0.4,
        },
      ],
    };
  }, [history]);

  const chartOptions = useMemo(() => ({
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: {
        labels: {
          color: '#cbd5e1',
        },
      },
    },
    scales: {
      y: {
        grid: {
          color: 'rgba(255, 255, 255, 0.05)',
        },
        ticks: {
          color: '#94a3b8',
        },
      },
      x: {
        grid: {
          display: false,
        },
        ticks: {
          color: '#94a3b8',
        },
      },
    },
  }), []);

  const activeDevices = summary?.topology.nodes ?? 0;
  const activeLinks = summary?.topology.links ?? 0;
  const trafficLogs = summary?.traffic.total_logs ?? 0;
  const recentActivity = summary?.recent_activity ?? [];
  const latestEvent = recentActivity[0];
  const recentEventCount = recentActivity.length;

  return (
    <div className="dashboard-container">
      <div className="dashboard-toolbar glass-panel">
        <div>
          <h2>Live Network Dashboard</h2>
          <p>Automatically refreshed from backend telemetry and graph data.</p>
        </div>
        <div className="toolbar-status">
          <div className="status-pill">
            <Clock3 size={16} />
            <span>{lastUpdated || 'Waiting for first refresh...'}</span>
          </div>
          <button className="refresh-btn" type="button" onClick={() => setRefreshTick(value => value + 1)}>
            <RefreshCw size={16} />
            Refresh view
          </button>
        </div>
      </div>

      {error && <div className="dashboard-error">{error}</div>}

      <div className="summary-grid">
        <div className="glass-card stat-card">
          <div className="stat-header">
            <h3>Active Devices</h3>
            <div className="icon-wrapper cyan">
              <Server size={20} />
            </div>
          </div>
          <div className="stat-value glow-text-cyan">{isLoading ? '—' : formatNumber(activeDevices)}</div>
          <div className="stat-footer positive">
            <ArrowUpRight size={16} />
            <span>{nodeTrend ?? 'Live snapshot'}</span>
          </div>
        </div>

        <div className="glass-card stat-card">
          <div className="stat-header">
            <h3>Topology Links</h3>
            <div className="icon-wrapper purple">
              <Network size={20} />
            </div>
          </div>
          <div className="stat-value glow-text-purple">{isLoading ? '—' : formatNumber(activeLinks)}</div>
          <div className="stat-footer positive">
            <ArrowUpRight size={16} />
            <span>{linkTrend ?? 'Live snapshot'}</span>
          </div>
        </div>

        <div className="glass-card stat-card">
          <div className="stat-header">
            <h3>Traffic Logs</h3>
            <div className="icon-wrapper alert">
              <Activity size={20} />
            </div>
          </div>
          <div className="stat-value" style={{ color: '#ef4444' }}>{isLoading ? '—' : formatNumber(trafficLogs)}</div>
          <div className="stat-footer negative">
            <ArrowDownRight size={16} />
            <span>{logTrend ?? 'Live snapshot'}</span>
          </div>
        </div>

        <div className="glass-card stat-card">
          <div className="stat-header">
            <h3>Recent Events</h3>
            <div className="icon-wrapper cyan">
              <ShieldAlert size={20} />
            </div>
          </div>
          <div className="stat-value glow-text-cyan">{isLoading ? '—' : formatNumber(recentEventCount)}</div>
          <div className="stat-footer positive">
            <ArrowUpRight size={16} />
            <span>{latestEvent ? `${latestEvent.protocol || 'FLOW'} activity received` : 'Waiting for packets'}</span>
          </div>
        </div>
      </div>

      <div className="dashboard-main glass-panel">
        <div className="chart-header">
          <div>
            <h3>Real-time Network Activity</h3>
          </div>
          <div className="chart-actions">
            <button className="active" type="button">
              {isRefreshing ? 'Refreshing...' : 'Live'}
            </button>
          </div>
        </div>
        <div className="chart-container">
          <Line options={chartOptions} data={chartData} />
        </div>
      </div>

      <div className="dashboard-row">
        <div className="glass-panel recent-alerts">
          <h3>Recent Activity</h3>
          <ul className="activity-list">
            {recentActivity.length > 0 ? (
              recentActivity.map(item => (
                <li key={item.id}>
                  <div className="activity-indicator cyan"></div>
                  <div className="activity-details">
                    <p>
                      {item.src_ip || 'Unknown'} → {item.dst_ip || 'Unknown'}
                      <strong> {item.protocol || 'FLOW'}</strong>
                    </p>
                    <span>
                      {item.packets} packets • {formatBytes(item.bytes)} • {new Date(item.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                    </span>
                  </div>
                </li>
              ))
            ) : (
              <li>
                <div className="activity-indicator purple"></div>
                <div className="activity-details">
                  <p>No traffic activity has been captured yet.</p>
                  <span>The dashboard will update automatically once packets arrive.</span>
                </div>
              </li>
            )}
          </ul>
        </div>
      </div>
    </div>
  );
};

export default Dashboard;
