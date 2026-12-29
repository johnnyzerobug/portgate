import type { MapSessionNode } from '@/types/api';
import { isSessionOnline } from '@/types/protocol';
import { projectLatLng } from './worldGeoData';

export type MapStatusFilter = 'all' | 'active' | 'pending' | 'reconnecting' | 'offline';

export interface PartitionedMapNodes {
  geoNodes: MapSessionNode[];
  lanNodes: MapSessionNode[];
  unknownNodes: MapSessionNode[];
}

export interface MapNodeCluster {
  id: string;
  x: number;
  y: number;
  lat: number;
  lng: number;
  label: string;
  nodes: MapSessionNode[];
  totalCount: number;
  onlineCount: number;
  pendingCount: number;
  reconnectingCount: number;
  offlineCount: number;
}

export function matchesMapStatusFilter(node: MapSessionNode, filter: MapStatusFilter): boolean {
  switch (filter) {
    case 'all':
      return true;
    case 'active':
      return isSessionOnline(node.status);
    case 'pending':
      return node.status === 'pending_approval';
    case 'reconnecting':
      return node.status === 'reconnecting';
    case 'offline':
      return (
        node.status === 'expired' ||
        node.status === 'rejected' ||
        node.status === 'force_closed' ||
        node.status === 'closed'
      );
  }
}

export function filterMapNodes(
  nodes: MapSessionNode[],
  filter: MapStatusFilter,
): MapSessionNode[] {
  if (filter === 'all') return nodes;
  return nodes.filter((node) => matchesMapStatusFilter(node, filter));
}

export function partitionMapNodes(nodes: MapSessionNode[]): PartitionedMapNodes {
  const geoNodes: MapSessionNode[] = [];
  const lanNodes: MapSessionNode[] = [];
  const unknownNodes: MapSessionNode[] = [];

  for (const node of nodes) {
    if (node.geo_source === 'lan') {
      lanNodes.push(node);
    } else if (
      node.geo_source === 'geoip' &&
      node.lat !== null &&
      node.lng !== null &&
      Number.isFinite(node.lat) &&
      Number.isFinite(node.lng)
    ) {
      geoNodes.push(node);
    } else {
      unknownNodes.push(node);
    }
  }

  return { geoNodes, lanNodes, unknownNodes };
}

/**
 * Clusters geo-positioned session nodes that share identical coordinates or lie
 * within `thresholdPx` (default 24px) at the active viewport zoom level.
 */
export function computeGeoClusters(
  geoNodes: MapSessionNode[],
  zoom = 1,
  thresholdPx = 24,
): MapNodeCluster[] {
  const safeZoom = Math.max(0.5, zoom);
  const clusters: Array<{
    sumX: number;
    sumY: number;
    sumLat: number;
    sumLng: number;
    nodes: MapSessionNode[];
  }> = [];

  for (const node of geoNodes) {
    if (node.lat === null || node.lng === null) continue;
    const pt = projectLatLng(node.lat, node.lng);
    let matched = false;

    for (const cluster of clusters) {
      const cx = cluster.sumX / cluster.nodes.length;
      const cy = cluster.sumY / cluster.nodes.length;
      const avgLat = cluster.sumLat / cluster.nodes.length;
      const avgLng = cluster.sumLng / cluster.nodes.length;

      const sameCoord =
        Math.abs(avgLat - node.lat) < 0.0001 && Math.abs(avgLng - node.lng) < 0.0001;
      const screenDistance = Math.hypot((pt.x - cx) * safeZoom, (pt.y - cy) * safeZoom);

      if (sameCoord || screenDistance <= thresholdPx) {
        cluster.nodes.push(node);
        cluster.sumX += pt.x;
        cluster.sumY += pt.y;
        cluster.sumLat += node.lat;
        cluster.sumLng += node.lng;
        matched = true;
        break;
      }
    }

    if (!matched) {
      clusters.push({
        sumX: pt.x,
        sumY: pt.y,
        sumLat: node.lat,
        sumLng: node.lng,
        nodes: [node],
      });
    }
  }

  return clusters.map((cluster, idx) => {
    const count = cluster.nodes.length;
    const x = cluster.sumX / count;
    const y = cluster.sumY / count;
    const lat = cluster.sumLat / count;
    const lng = cluster.sumLng / count;

    let onlineCount = 0;
    let pendingCount = 0;
    let reconnectingCount = 0;
    let offlineCount = 0;

    for (const n of cluster.nodes) {
      if (isSessionOnline(n.status)) {
        onlineCount += 1;
      } else if (n.status === 'pending_approval') {
        pendingCount += 1;
      } else if (n.status === 'reconnecting') {
        reconnectingCount += 1;
      } else {
        offlineCount += 1;
      }
    }

    const first = cluster.nodes[0];
    const cityLabel = first.city || first.country || first.country_code || '位置节点';
    const id = count === 1 ? `node-${first.session_id}` : `cluster-${idx}-${first.session_id}`;

    return {
      id,
      x,
      y,
      lat,
      lng,
      label: cityLabel,
      nodes: cluster.nodes,
      totalCount: count,
      onlineCount,
      pendingCount,
      reconnectingCount,
      offlineCount,
    };
  });
}
