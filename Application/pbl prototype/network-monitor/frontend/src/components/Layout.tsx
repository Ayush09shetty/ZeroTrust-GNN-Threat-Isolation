import { Outlet, NavLink } from 'react-router-dom';
import { Activity, Network, Shield, Settings, Server, Monitor, AlertTriangle, ShieldAlert, Bot } from 'lucide-react';
import './Layout.css';

const Layout = () => {
  return (
    <div className="layout-container">
      <aside className="sidebar glass-panel">
        <div className="brand">
          <Server className="brand-icon" size={28} />
          <h1 className="glow-text-cyan">NetPulse</h1>
        </div>
        
        <nav className="nav-menu">
          <NavLink to="/" className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}>
            <Activity size={20} />
            <span>Dashboard</span>
          </NavLink>
          <NavLink to="/graph" className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}>
            <Network size={20} />
            <span>Live Graph</span>
          </NavLink>
          <NavLink to="/network/devices" className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}>
            <Monitor size={20} />
            <span>Devices</span>
          </NavLink>
          <NavLink to="/network/flows" className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}>
            <Network size={20} />
            <span>Flow Logs</span>
          </NavLink>
          <NavLink to="/security/alerts" className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}>
            <AlertTriangle size={20} />
            <span>Threat Alerts</span>
          </NavLink>
          <NavLink to="/security/isolation" className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}>
            <ShieldAlert size={20} />
            <span>Isolation</span>
          </NavLink>
          <NavLink to="/system/agent" className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}>
            <Bot size={20} />
            <span>Agent Status</span>
          </NavLink>
          <div className="nav-item disabled">
            <Shield size={20} />
            <span>Security</span>
          </div>
          <NavLink to="/settings" className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}>
            <Settings size={20} />
            <span>Settings</span>
          </NavLink>
        </nav>

        <div className="sidebar-footer">
          <div className="status-container">
            <span className="status-indicator"></span>
            <span className="status-text">System Online</span>
          </div>
        </div>
      </aside>
      
      <main className="main-content">
        <header className="top-header glass-panel">
          <h2>Network Monitoring Center</h2>
          <div className="user-profile">
            <div className="avatar" onClick={() => {
              localStorage.removeItem('token');
              localStorage.removeItem('refresh');
              window.location.href = '/login';
            }} style={{cursor: 'pointer'}} title="Click to Logout">Logout</div>
          </div>
        </header>
        <div className="page-content">
          <Outlet />
        </div>
      </main>
    </div>
  );
};

export default Layout;
