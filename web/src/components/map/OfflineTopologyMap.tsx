import { useMemo, useRef, useState } from 'react';
import {
  Crosshair,
  Globe,
  HelpCircle,
  Minus,
  Network,
  Plus,
  RotateCcw,
  Server,
  X,
} from 'lucide-react';
import type { MapSessionNode, ServerNodeInfo } from '@/types/api';
import { isSessionOnline } from '@/types/protocol';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { SessionStatusBadge } from '@/components/ui/status-badges';
import { cn, formatGeoLocation } from '@/lib/utils';
import {
  computeGeoClusters,
  filterMapNodes,
  partitionMapNodes,
  type MapNodeCluster,
  type MapStatusFilter,
} from './clusterNodes';
import {
  createArcPath,
  LATITUDE_GRATICULES,
  LONGITUDE_GRATICULES,
  MAP_HEIGHT,
  MAP_WIDTH,
  projectLatLng,
  WORLD_LANDMASS_PATHS,
} from './worldGeoData';

export interface OfflineTopologyMapProps {
  serverNode: ServerNodeInfo;
  nodes: MapSessionNode[];
  onSelectSession: (node: MapSessionNode) => void;
  selectedSessionId?: string | null;
}

const FILTER_OPTIONS: Array<{ value: MapStatusFilter; label: string }> = [
  { value: 'all', label: '全部' },
  { value: 'active', label: '运行中' },
  { value: 'pending', label: '待审批' },
  { value: 'reconnecting', label: '重连中' },
  { value: 'offline', label: '离线' },
];

const DEFAULT_SERVER_LAT = 31.23;
const DEFAULT_SERVER_LNG = 121.47;

export function OfflineTopologyMap({
  serverNode,
  nodes,
  onSelectSession,
  selectedSessionId,
}: OfflineTopologyMapProps) {
  const [statusFilter, setStatusFilter] = useState<MapStatusFilter>('all');
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [dragging, setDragging] = useState(false);
  const dragStartRef = useRef<{ x: number; y: number; panX: number; panY: number } | null>(null);
  const [expandedClusterId, setExpandedClusterId] = useState<string | null>(null);
  const [lanGroupExpanded, setLanGroupExpanded] = useState(true);

  const filteredNodes = useMemo(
    () => filterMapNodes(nodes, statusFilter),
    [nodes, statusFilter],
  );

  const { geoNodes, lanNodes, unknownNodes } = useMemo(
    () => partitionMapNodes(filteredNodes),
    [filteredNodes],
  );

  const clusters = useMemo(
    () => computeGeoClusters(geoNodes, zoom, 24),
    [geoNodes, zoom],
  );

  const expandedCluster = useMemo(
    () => clusters.find((c) => c.id === expandedClusterId) ?? null,
    [clusters, expandedClusterId],
  );

  const serverPoint = useMemo(() => {
    const lat =
      serverNode.lat !== null && Number.isFinite(serverNode.lat)
        ? serverNode.lat
        : DEFAULT_SERVER_LAT;
    const lng =
      serverNode.lng !== null && Number.isFinite(serverNode.lng)
        ? serverNode.lng
        : DEFAULT_SERVER_LNG;
    return projectLatLng(lat, lng);
  }, [serverNode.lat, serverNode.lng]);

  const handleZoomIn = () => setZoom((z) => Math.min(6, Number((z * 1.35).toFixed(2))));
  const handleZoomOut = () => setZoom((z) => Math.max(1, Number((z / 1.35).toFixed(2))));
  const handleResetView = () => {
    setZoom(1);
    setPan({ x: 0, y: 0 });
    setExpandedClusterId(null);
  };

  const handleWheel: React.WheelEventHandler<HTMLDivElement> = (e) => {
    e.preventDefault();
    const factor = e.deltaY < 0 ? 1.15 : 1 / 1.15;
    setZoom((z) => Math.max(1, Math.min(6, Number((z * factor).toFixed(2)))));
  };

  const handlePointerDown: React.PointerEventHandler<SVGSVGElement> = (e) => {
    if ((e.target as Element).closest('[data-map-interactive="true"]')) {
      return;
    }
    setDragging(true);
    dragStartRef.current = {
      x: e.clientX,
      y: e.clientY,
      panX: pan.x,
      panY: pan.y,
    };
  };

  const handlePointerMove: React.PointerEventHandler<SVGSVGElement> = (e) => {
    if (!dragging || !dragStartRef.current) return;
    const dx = e.clientX - dragStartRef.current.x;
    const dy = e.clientY - dragStartRef.current.y;
    setPan({
      x: Math.max(-420, Math.min(420, dragStartRef.current.panX + dx)),
      y: Math.max(-240, Math.min(240, dragStartRef.current.panY + dy)),
    });
  };

  const handlePointerUp = () => {
    setDragging(false);
    dragStartRef.current = null;
  };

  const handleClusterClick = (cluster: MapNodeCluster) => {
    if (cluster.totalCount === 1) {
      setExpandedClusterId(null);
      onSelectSession(cluster.nodes[0]);
    } else {
      setExpandedClusterId((prev) => (prev === cluster.id ? null : cluster.id));
    }
  };

  const getClusterColor = (cluster: MapNodeCluster) => {
    if (cluster.onlineCount > 0) return { fill: '#10b981', stroke: '#6ee7b7', arc: '#38bdf8' };
    if (cluster.pendingCount > 0) return { fill: '#f59e0b', stroke: '#fde68a', arc: '#f59e0b' };
    if (cluster.reconnectingCount > 0) return { fill: '#38bdf8', stroke: '#bae6fd', arc: '#38bdf8' };
    return { fill: '#64748b', stroke: '#94a3b8', arc: '#475569' };
  };

  return (
    <div className="flex flex-col overflow-hidden rounded-lg border border-slate-800/90 bg-slate-950/90 shadow-lg">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/90 bg-slate-900/80 px-4 py-2.5">
        <div className="flex items-center gap-2.5">
          <div className="flex items-center gap-1.5 text-sm font-semibold text-slate-100">
            <Globe className="h-4 w-4 text-sky-400" />
            <span>离线地理拓扑地图</span>
          </div>
          <Badge variant="outline" className="border-slate-700/80 text-[10px] text-slate-400">
            纯离线矢量 · 零外部瓦片
          </Badge>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {/* Status filter pills */}
          <div
            role="group"
            aria-label="节点状态筛选"
            className="inline-flex items-center rounded-md border border-slate-800 bg-slate-950/80 p-0.5"
          >
            {FILTER_OPTIONS.map((opt) => (
              <button
                key={opt.value}
                type="button"
                onClick={() => {
                  setStatusFilter(opt.value);
                  setExpandedClusterId(null);
                }}
                className={cn(
                  'rounded px-2 py-1 text-[11px] font-medium transition-colors',
                  statusFilter === opt.value
                    ? 'bg-sky-500/20 text-sky-300'
                    : 'text-slate-400 hover:text-slate-200',
                )}
              >
                {opt.label}
              </button>
            ))}
          </div>

          {/* Zoom & reset controls */}
          <div className="inline-flex items-center gap-1">
            <Button
              type="button"
              variant="outline"
              size="icon-sm"
              aria-label="放大地图"
              onClick={handleZoomIn}
            >
              <Plus className="h-3.5 w-3.5" />
            </Button>
            <span className="min-w-[3.2rem] text-center font-mono text-[11px] tabular-nums text-slate-400">
              {Math.round(zoom * 100)}%
            </span>
            <Button
              type="button"
              variant="outline"
              size="icon-sm"
              aria-label="缩小地图"
              onClick={handleZoomOut}
            >
              <Minus className="h-3.5 w-3.5" />
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              aria-label="重置视图"
              onClick={handleResetView}
            >
              <RotateCcw className="h-3 w-3" />
              重置
            </Button>
          </div>
        </div>
      </div>

      {/* Viewport */}
      <div
        className="relative h-[430px] w-full select-none overflow-hidden bg-[radial-gradient(ellipse_at_center,_rgba(14,165,233,0.08)_0%,_rgba(2,6,23,0.98)_72%)]"
        onWheel={handleWheel}
      >
        <svg
          data-testid="offline-topology-svg"
          viewBox={`0 0 ${MAP_WIDTH} ${MAP_HEIGHT}`}
          className={cn(
            'h-full w-full',
            dragging ? 'cursor-grabbing' : 'cursor-grab',
          )}
          onPointerDown={handlePointerDown}
          onPointerMove={handlePointerMove}
          onPointerUp={handlePointerUp}
          onPointerLeave={handlePointerUp}
        >
          <defs>
            <radialGradient id="pg-server-glow" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#38bdf8" stopOpacity="0.65" />
              <stop offset="100%" stopColor="#38bdf8" stopOpacity="0" />
            </radialGradient>
          </defs>

          <g
            transform={`translate(${MAP_WIDTH / 2 + pan.x}, ${MAP_HEIGHT / 2 + pan.y}) scale(${zoom}) translate(${-MAP_WIDTH / 2}, ${-MAP_HEIGHT / 2})`}
          >
            {/* Graticule grid */}
            <g stroke="#1e293b" strokeWidth={0.6 / zoom} strokeDasharray="3 4" opacity="0.6">
              {LATITUDE_GRATICULES.map((lat) => {
                const y = projectLatLng(lat, 0).y;
                return <line key={`lat-${lat}`} x1={0} y1={y} x2={MAP_WIDTH} y2={y} />;
              })}
              {LONGITUDE_GRATICULES.map((lng) => {
                const x = projectLatLng(0, lng).x;
                return <line key={`lng-${lng}`} x1={x} y1={0} x2={x} y2={MAP_HEIGHT} />;
              })}
            </g>

            {/* Offline Vector World Continents */}
            <g data-testid="world-vector-landmasses">
              {WORLD_LANDMASS_PATHS.map((region) => (
                <path
                  key={region.id}
                  d={region.d}
                  fill="#132036"
                  stroke="#293d5c"
                  strokeWidth={0.9 / zoom}
                  strokeLinejoin="round"
                />
              ))}
            </g>

            {/* Curved connection arcs from each cluster to central gateway */}
            <g>
              {clusters.map((cluster) => {
                const colors = getClusterColor(cluster);
                const arc = createArcPath({ x: cluster.x, y: cluster.y }, serverPoint);
                const isLive = cluster.onlineCount > 0;
                return (
                  <path
                    key={`arc-${cluster.id}`}
                    d={arc}
                    fill="none"
                    stroke={colors.arc}
                    strokeWidth={(isLive ? 1.6 : 1.1) / zoom}
                    strokeOpacity={isLive ? 0.8 : 0.45}
                    strokeDasharray={isLive ? '6 4' : '3 4'}
                    className={isLive ? 'animate-dash-flow' : undefined}
                  />
                );
              })}
            </g>

            {/* Central Public Gateway Node */}
            <g
              data-testid="server-gateway-node"
              transform={`translate(${serverPoint.x}, ${serverPoint.y})`}
            >
              <circle r={20 / zoom} fill="url(#pg-server-glow)" />
              <circle
                r={7 / zoom}
                fill="#0284c7"
                stroke="#e0f2fe"
                strokeWidth={1.8 / zoom}
              />
              <text
                y={16 / zoom}
                textAnchor="middle"
                fill="#bae6fd"
                fontSize={10 / zoom}
                fontWeight={600}
              >
                网关 · {serverNode.public_host || 'PortGate'}
              </text>
            </g>

            {/* Session / Cluster Markers */}
            <g>
              {clusters.map((cluster) => {
                const colors = getClusterColor(cluster);
                const isCluster = cluster.totalCount > 1;
                const isSelected =
                  expandedClusterId === cluster.id ||
                  cluster.nodes.some((n) => n.session_id === selectedSessionId);
                const radius = (isCluster ? 11.5 : 6.5) / zoom;

                return (
                  <g
                    key={cluster.id}
                    data-map-interactive="true"
                    data-testid={isCluster ? `map-cluster-${cluster.id}` : `map-node-${cluster.nodes[0].session_id}`}
                    data-cluster-count={cluster.totalCount}
                    role="button"
                    tabIndex={0}
                    aria-label={
                      isCluster
                        ? `${cluster.label} 聚类节点，在线 ${cluster.onlineCount}/${cluster.totalCount}`
                        : `${cluster.nodes[0].identity_name} (${cluster.label})`
                    }
                    transform={`translate(${cluster.x}, ${cluster.y})`}
                    className="cursor-pointer outline-none"
                    onClick={(e) => {
                      e.stopPropagation();
                      handleClusterClick(cluster);
                    }}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        handleClusterClick(cluster);
                      }
                    }}
                  >
                    {isSelected && (
                      <circle
                        r={radius + 5 / zoom}
                        fill="none"
                        stroke="#38bdf8"
                        strokeWidth={1.6 / zoom}
                      />
                    )}
                    <circle
                      r={radius}
                      fill={colors.fill}
                      stroke={colors.stroke}
                      strokeWidth={1.5 / zoom}
                    />
                    {isCluster ? (
                      <text
                        textAnchor="middle"
                        dominantBaseline="central"
                        fill="#020617"
                        fontSize={8.5 / zoom}
                        fontWeight={700}
                      >
                        {cluster.onlineCount}/{cluster.totalCount}
                      </text>
                    ) : null}
                    <text
                      y={radius + 10 / zoom}
                      textAnchor="middle"
                      fill="#cbd5e1"
                      fontSize={9 / zoom}
                    >
                      {isCluster
                        ? `${cluster.label} (${cluster.totalCount})`
                        : cluster.nodes[0].identity_name}
                    </text>
                  </g>
                );
              })}
            </g>
          </g>
        </svg>

        {/* Legend (top-left) */}
        <div className="pointer-events-none absolute left-3 top-3 flex flex-wrap items-center gap-3 rounded-md border border-slate-800/80 bg-slate-950/85 px-2.5 py-1.5 text-[11px] text-slate-300 backdrop-blur-sm">
          <span className="inline-flex items-center gap-1.5">
            <Server className="h-3 w-3 text-sky-400" />
            公网网关
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-emerald-400" />
            运行中
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-amber-400" />
            待审批
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-sky-400" />
            重连中
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-slate-500" />
            离线
          </span>
        </div>

        {/* Expanded multi-node cluster popover */}
        {expandedCluster && (
          <div
            data-testid="cluster-session-popover"
            className="absolute right-3 top-3 z-20 w-72 overflow-hidden rounded-lg border border-sky-500/40 bg-slate-900/95 shadow-2xl backdrop-blur-md"
          >
            <div className="flex items-center justify-between border-b border-slate-800 px-3 py-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-100">
                <Crosshair className="h-3.5 w-3.5 text-sky-400" />
                <span>
                  {expandedCluster.label} · 在线 {expandedCluster.onlineCount}/{expandedCluster.totalCount}
                </span>
              </div>
              <button
                type="button"
                aria-label="关闭聚类列表"
                onClick={() => setExpandedClusterId(null)}
                className="rounded p-0.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
            <div className="max-h-60 divide-y divide-slate-800/80 overflow-y-auto">
              {expandedCluster.nodes.map((node) => (
                <button
                  key={node.session_id}
                  type="button"
                  onClick={() => onSelectSession(node)}
                  className="flex w-full items-center justify-between gap-2 px-3 py-2 text-left transition-colors hover:bg-slate-800/70"
                >
                  <div className="min-w-0">
                    <div className="truncate text-xs font-medium text-slate-100">
                      {node.identity_name}
                    </div>
                    <div className="truncate font-mono text-[11px] text-slate-400">
                      {node.session_remark || node.remote_ip}
                    </div>
                  </div>
                  <div className="flex shrink-0 flex-col items-end gap-1">
                    <SessionStatusBadge status={node.status} />
                    <span className="font-mono text-[10px] tabular-nums text-slate-400">
                      {node.active_mappings} 映射 · {node.active_conns} 连接
                    </span>
                  </div>
                </button>
              ))}
            </div>
          </div>
        )}

        {/* Corner LAN / Unknown Location Group Panel */}
        <div
          data-testid="lan-unknown-panel"
          className="absolute bottom-3 left-3 z-10 w-72 overflow-hidden rounded-lg border border-slate-700/80 bg-slate-900/92 shadow-xl backdrop-blur-md"
        >
          <button
            type="button"
            onClick={() => setLanGroupExpanded((v) => !v)}
            className="flex w-full items-center justify-between border-b border-slate-800/90 px-3 py-2 text-left hover:bg-slate-800/40"
          >
            <div className="flex items-center gap-1.5 text-xs font-medium text-slate-200">
              <Network className="h-3.5 w-3.5 text-sky-400" />
              <span>LAN / 未知位置分组</span>
            </div>
            <div className="flex items-center gap-1.5">
              <Badge variant="secondary" className="font-mono text-[10px]">
                LAN {lanNodes.length}
              </Badge>
              <Badge variant="outline" className="font-mono text-[10px]">
                未知 {unknownNodes.length}
              </Badge>
            </div>
          </button>

          {lanGroupExpanded && (
            <div className="max-h-40 overflow-y-auto px-2 py-1.5">
              {lanNodes.length === 0 && unknownNodes.length === 0 ? (
                <div className="px-2 py-2 text-[11px] text-slate-500">
                  当前筛选下无私有网段或未知定位会话
                </div>
              ) : (
                <div className="space-y-1.5">
                  {lanNodes.length > 0 && (
                    <div>
                      <div className="mb-1 flex items-center gap-1 px-1 text-[10px] font-medium uppercase tracking-wider text-sky-400">
                        <Network className="h-3 w-3" />
                        <span>私有网段 (LAN)</span>
                      </div>
                      <div className="space-y-1">
                        {lanNodes.map((node) => (
                          <button
                            key={node.session_id}
                            type="button"
                            onClick={() => onSelectSession(node)}
                            className={cn(
                              'flex w-full items-center justify-between rounded px-2 py-1.5 text-left text-xs transition-colors hover:bg-slate-800/80',
                              selectedSessionId === node.session_id && 'bg-sky-500/15',
                            )}
                          >
                            <div className="min-w-0">
                              <div className="truncate font-medium text-slate-100">
                                {node.identity_name}
                              </div>
                              <div className="truncate font-mono text-[10px] text-slate-400">
                                {node.remote_ip} · {formatGeoLocation(node)}
                              </div>
                            </div>
                            <span
                              className={cn(
                                'ml-2 h-2 w-2 shrink-0 rounded-full',
                                isSessionOnline(node.status)
                                  ? 'bg-emerald-400'
                                  : node.status === 'pending_approval'
                                    ? 'bg-amber-400'
                                    : 'bg-slate-500',
                              )}
                            />
                          </button>
                        ))}
                      </div>
                    </div>
                  )}

                  {unknownNodes.length > 0 && (
                    <div>
                      <div className="mb-1 flex items-center gap-1 px-1 text-[10px] font-medium uppercase tracking-wider text-slate-400">
                        <HelpCircle className="h-3 w-3" />
                        <span>未知位置</span>
                      </div>
                      <div className="space-y-1">
                        {unknownNodes.map((node) => (
                          <button
                            key={node.session_id}
                            type="button"
                            onClick={() => onSelectSession(node)}
                            className={cn(
                              'flex w-full items-center justify-between rounded px-2 py-1.5 text-left text-xs transition-colors hover:bg-slate-800/80',
                              selectedSessionId === node.session_id && 'bg-sky-500/15',
                            )}
                          >
                            <div className="min-w-0">
                              <div className="truncate font-medium text-slate-100">
                                {node.identity_name}
                              </div>
                              <div className="truncate font-mono text-[10px] text-slate-400">
                                {node.remote_ip}
                              </div>
                            </div>
                            <span
                              className={cn(
                                'ml-2 h-2 w-2 shrink-0 rounded-full',
                                isSessionOnline(node.status)
                                  ? 'bg-emerald-400'
                                  : node.status === 'pending_approval'
                                    ? 'bg-amber-400'
                                    : 'bg-slate-500',
                              )}
                            />
                          </button>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
