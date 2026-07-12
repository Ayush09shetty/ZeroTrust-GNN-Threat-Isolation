import { useState, useCallback, useRef, useEffect, FormEvent } from 'react';
import ForceGraph2D from 'react-force-graph-2d';
import { Maximize2, RefreshCw, Filter, Plus, X } from 'lucide-react';
import './NetworkGraph.css';

const NODE_R = 5; // base node radius in canvas pixels

const NetworkGraph = () => {
  const fgRef = useRef<any>(null);
  const [data, setData] = useState<{ nodes: any[]; links: any[] }>({ nodes: [], links: [] });
  const [dimensions, setDimensions] = useState({ width: 800, height: 600 });
  const [isAddModalOpen, setIsAddModalOpen] = useState(false);
  const [newDevice, setNewDevice] = useState({ name: '', type: 'pc', connectTo: '' });
  const containerRef = useRef<HTMLDivElement>(null);

  // ── Colour map ─────────────────────────────────────────────────────────────
  const getNodeColor = (node: any): string => {
    switch (node.type) {
      case 'router':  return '#ef4444';
      case 'switch':  return '#8b5cf6';
      case 'server':  return '#10b981';
      case 'mobile':  return '#f59e0b';
      case 'pc':
      default:        return '#06b6d4';
    }
  };

  // ── Custom canvas renderer — circle + hostname + IP label ──────────────────
  const paintNode = useCallback((node: any, ctx: CanvasRenderingContext2D, globalScale: number) => {
    const r     = NODE_R;
    const color = getNodeColor(node);
    // Show hostname if it differs from IP; always show IP below
    const label = node.name && node.name !== node.id ? node.name : '';
    const ip    = String(node.id ?? '');

    // Glow effect
    ctx.shadowColor = color;
    ctx.shadowBlur  = 12;

    // Circle fill
    ctx.beginPath();
    ctx.arc(node.x, node.y, r, 0, 2 * Math.PI, false);
    ctx.fillStyle = color;
    ctx.fill();

    // Circle border
    ctx.strokeStyle = 'rgba(255,255,255,0.35)';
    ctx.lineWidth   = 1.5;
    ctx.stroke();

    ctx.shadowBlur = 0; // reset shadow before text

    // Hostname above node (bold)
    if (label) {
      const fs = Math.max(10 / globalScale, 3);
      ctx.font         = `bold ${fs}px Inter, sans-serif`;
      ctx.textAlign    = 'center';
      ctx.textBaseline = 'bottom';
      ctx.fillStyle    = 'rgba(255,255,255,0.92)';
      ctx.fillText(label, node.x, node.y - r - 2);
    }

    // IP address below node — always rendered
    if (ip) {
      const fs = Math.max(9 / globalScale, 2.5);
      ctx.font         = `${fs}px 'Courier New', monospace`;
      ctx.textAlign    = 'center';
      ctx.textBaseline = 'top';
      ctx.fillStyle    = 'rgba(190,215,255,0.88)';
      ctx.fillText(ip, node.x, node.y + r + 2);
    }
  }, []);

  // ── Topology fetch — preserves existing node positions on each poll ─────────
  const fetchTopology = useCallback(async () => {
    try {
      const { default: api } = await import('../utils/api');
      const response = await api.get('/network/topology');
      const incoming = response.data as { nodes: any[]; links: any[] };

      setData(prev => {
        // Save the current simulation positions so nodes don't teleport on refresh
        const posMap: Record<string, { x: number; y: number; vx?: number; vy?: number }> = {};
        prev.nodes.forEach(n => {
          if (n.x !== undefined) posMap[n.id] = { x: n.x, y: n.y, vx: n.vx, vy: n.vy };
        });
        return {
          nodes: incoming.nodes.map(n => ({ ...n, ...(posMap[n.id] ?? {}) })),
          links: incoming.links,
        };
      });
    } catch (err) {
      console.error('Failed to fetch topology', err);
    }
  }, []);

  useEffect(() => {
    fetchTopology();
    const id = setInterval(fetchTopology, 20_000);
    return () => clearInterval(id);
  }, [fetchTopology]);

  // ── Responsive canvas size ─────────────────────────────────────────────────
  const updateDimensions = useCallback(() => {
    if (containerRef.current) {
      setDimensions({
        width:  containerRef.current.clientWidth,
        height: containerRef.current.clientHeight,
      });
    }
  }, []);

  useEffect(() => {
    updateDimensions();
    const t = setTimeout(updateDimensions, 100);
    window.addEventListener('resize', updateDimensions);
    return () => { window.removeEventListener('resize', updateDimensions); clearTimeout(t); };
  }, [updateDimensions]);

  // ── Click → zoom in ────────────────────────────────────────────────────────
  const handleNodeClick = useCallback((node: any) => {
    fgRef.current?.centerAt(node.x, node.y, 800);
    fgRef.current?.zoom(4, 1500);
  }, []);

  // ── Add device (local UI only) ─────────────────────────────────────────────
  const handleAddDevice = (e: FormEvent) => {
    e.preventDefault();
    if (!newDevice.name) return;

    const newNode = {
      id:   `man_${Date.now()}`,
      name: newDevice.name,
      type: newDevice.type,
      val:  ['server', 'router', 'switch'].includes(newDevice.type) ? 15 : 8,
    };
    const newLink = { source: newDevice.connectTo || newNode.id, target: newNode.id };

    setData(prev => ({ nodes: [...prev.nodes, newNode], links: [...prev.links, newLink] }));
    setNewDevice({ name: '', type: 'pc', connectTo: '' });
    setIsAddModalOpen(false);
  };

  const connectableNodes = data.nodes.filter(n =>
    n.type === 'router' || n.type === 'switch' || n.type === 'server'
  );

  return (
    <div className="graph-page-container">
      <div className="graph-header glass-panel">
        <div className="header-info">
          <h2>Live Topology</h2>
          <span className="node-count">{data.nodes.length} Nodes Online</span>
        </div>

        <div className="graph-controls">
          <button className="control-btn accent" onClick={() => setIsAddModalOpen(true)} title="Add Device">
            <Plus size={18} />
          </button>
          <button className="control-btn" onClick={fetchTopology} title="Refresh Data">
            <RefreshCw size={18} />
          </button>
          <button className="control-btn" title="Filter Nodes">
            <Filter size={18} />
          </button>
          <button className="control-btn" onClick={() => fgRef.current?.zoomToFit(400)} title="Fit to Screen">
            <Maximize2 size={18} />
          </button>
        </div>
      </div>

      <div className="graph-wrapper glass-panel" ref={containerRef}>
        <ForceGraph2D
          ref={fgRef}
          width={dimensions.width}
          height={dimensions.height}
          graphData={data}

          // Custom renderer — draws labelled nodes with IP address
          nodeCanvasObject={paintNode}
          nodeCanvasObjectMode={() => 'replace'}

          // Fluid, springy force simulation
          d3AlphaDecay={0.01}     // slower thermal cooling → stays animated longer
          d3VelocityDecay={0.25}  // less friction → smooth drag

          // Invisible hit area larger than the drawn node (easier to grab)
          nodePointerAreaPaint={(node, color, ctx) => {
            ctx.fillStyle = color;
            ctx.beginPath();
            ctx.arc(node.x, node.y, NODE_R + 5, 0, 2 * Math.PI, false);
            ctx.fill();
          }}

          // Links
          linkColor={() => 'rgba(255,255,255,0.2)'}
          linkWidth={1.5}
          linkDirectionalParticles={2}
          linkDirectionalParticleSpeed={0.006}
          linkDirectionalParticleWidth={2}

          onNodeClick={handleNodeClick}
          backgroundColor="transparent"
        />

        <div className="graph-legend glass-panel">
          <div className="legend-item"><span className="dot" style={{ backgroundColor: '#ef4444' }} /> Router</div>
          <div className="legend-item"><span className="dot" style={{ backgroundColor: '#8b5cf6' }} /> Switch</div>
          <div className="legend-item"><span className="dot" style={{ backgroundColor: '#10b981' }} /> Server</div>
          <div className="legend-item"><span className="dot" style={{ backgroundColor: '#06b6d4' }} /> PC</div>
          <div className="legend-item"><span className="dot" style={{ backgroundColor: '#f59e0b' }} /> Mobile</div>
        </div>
      </div>

      {isAddModalOpen && (
        <div className="modal-overlay">
          <div className="modal-content glass-card">
            <div className="modal-header">
              <h3>Add New Device</h3>
              <button className="close-btn" onClick={() => setIsAddModalOpen(false)}>
                <X size={20} />
              </button>
            </div>

            <form onSubmit={handleAddDevice} className="add-device-form">
              <div className="form-group">
                <label>Device Name</label>
                <input
                  type="text"
                  value={newDevice.name}
                  onChange={e => setNewDevice({ ...newDevice, name: e.target.value })}
                  placeholder="e.g. Workstation-12"
                  autoFocus
                  required
                />
              </div>

              <div className="form-group">
                <label>Device Type</label>
                <select value={newDevice.type} onChange={e => setNewDevice({ ...newDevice, type: e.target.value })}>
                  <option value="pc">PC / Desktop</option>
                  <option value="mobile">Mobile Device</option>
                  <option value="server">Server</option>
                  <option value="router">Router</option>
                  <option value="switch">Switch</option>
                </select>
              </div>

              <div className="form-group">
                <label>Connect To</label>
                <select value={newDevice.connectTo} onChange={e => setNewDevice({ ...newDevice, connectTo: e.target.value })}>
                  <option value="">— None —</option>
                  {connectableNodes.map(node => (
                    <option key={node.id} value={node.id}>{node.name} ({node.type})</option>
                  ))}
                </select>
              </div>

              <div className="form-actions">
                <button type="button" className="btn-secondary" onClick={() => setIsAddModalOpen(false)}>Cancel</button>
                <button type="submit" className="btn-primary">Add Device</button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};

export default NetworkGraph;
