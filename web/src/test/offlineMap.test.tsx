import { describe, expect, it } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { computeGeoClusters, partitionMapNodes } from '@/components/map/clusterNodes';
import { OfflineTopologyMap } from '@/components/map/OfflineTopologyMap';
import { SessionMapDrawer } from '@/components/map/SessionMapDrawer';
import { WORLD_LANDMASS_PATHS } from '@/components/map/worldGeoData';
import type { MapSessionNode, ServerNodeInfo } from '@/types/api';
import { useState } from 'react';

const SERVER_NODE: ServerNodeInfo = {
  public_host: 'gate.example.com',
  version: '0.2.0',
  geo_source: 'geoip',
  country: 'China',
  city: 'Shanghai',
  lat: 31.23,
  lng: 121.47,
};

function makeNode(overrides: Partial<MapSessionNode> & { session_id: string }): MapSessionNode {
  return {
    identity_id: 'id-1',
    identity_name: '默认标识',
    session_remark: '',
    status: 'active',
    remote_ip: '203.0.113.1',
    geo_source: 'geoip',
    country_code: 'CN',
    country: 'China',
    city: 'Shanghai',
    lat: 31.23,
    lng: 121.47,
    active_mappings: 2,
    active_conns: 4,
    expires_at_ms: Date.now() + 3600_000,
    rtt_ms: 20,
    ...overrides,
  };
}

describe('Offline Vector World Topology Map', () => {
  it('clusters same-city / <= 24px nearby coordinates and separates LAN / unknown sources', () => {
    const nodes: MapSessionNode[] = [
      // Same exact city (Shanghai)
      makeNode({ session_id: 's-sh-1', identity_name: '上海A', lat: 31.23, lng: 121.47 }),
      makeNode({ session_id: 's-sh-2', identity_name: '上海B', lat: 31.23, lng: 121.47, status: 'pending_approval' }),
      // Nearby city within 24px at zoom=1 (Suzhou ~ 3px away from Shanghai in 1000x500 viewBox)
      makeNode({ session_id: 's-sz-1', identity_name: '苏州C', city: 'Suzhou', lat: 31.3, lng: 120.62 }),
      // Far away node (Frankfurt)
      makeNode({
        session_id: 's-de-1',
        identity_name: '法兰克福D',
        country: 'Germany',
        city: 'Frankfurt',
        lat: 50.11,
        lng: 8.68,
      }),
      // LAN private network node
      makeNode({
        session_id: 's-lan-1',
        identity_name: '内网测试机',
        remote_ip: '192.168.10.22',
        geo_source: 'lan',
        country: '',
        city: '',
        lat: null,
        lng: null,
      }),
      // Unknown location node
      makeNode({
        session_id: 's-unk-1',
        identity_name: '未知来源设备',
        remote_ip: '198.51.100.99',
        geo_source: 'unknown',
        country: '',
        city: '',
        lat: null,
        lng: null,
      }),
    ];

    const { geoNodes, lanNodes, unknownNodes } = partitionMapNodes(nodes);
    expect(geoNodes).toHaveLength(4);
    expect(lanNodes.map((n) => n.session_id)).toEqual(['s-lan-1']);
    expect(unknownNodes.map((n) => n.session_id)).toEqual(['s-unk-1']);

    const clusters = computeGeoClusters(geoNodes, 1, 24);
    expect(clusters).toHaveLength(2);

    const eastChinaCluster = clusters.find((c) => c.totalCount === 3)!;
    expect(eastChinaCluster).toBeDefined();
    expect(eastChinaCluster.onlineCount).toBe(2);
    expect(eastChinaCluster.pendingCount).toBe(1);

    const europeCluster = clusters.find((c) => c.totalCount === 1)!;
    expect(europeCluster.nodes[0].session_id).toBe('s-de-1');
  });

  it('expands cluster list on click, opens right detail drawer on session selection, and contains zero external tile URLs', async () => {
    const user = userEvent.setup();
    const queryClient = new QueryClient();
    const nodes: MapSessionNode[] = [
      makeNode({
        session_id: 's-sh-1',
        identity_name: '华东产线-设备1',
        session_remark: 'PLC网关A',
        lat: 31.23,
        lng: 121.47,
        active_mappings: 3,
        active_conns: 7,
      }),
      makeNode({
        session_id: 's-sh-2',
        identity_name: '华东产线-设备2',
        session_remark: 'PLC网关B',
        lat: 31.23,
        lng: 121.47,
        status: 'pending_approval',
        active_mappings: 1,
        active_conns: 0,
      }),
      makeNode({
        session_id: 's-lan-1',
        identity_name: '机房内网机',
        remote_ip: '10.0.0.15',
        geo_source: 'lan',
        lat: null,
        lng: null,
      }),
      makeNode({
        session_id: 's-unk-1',
        identity_name: '未知定位机',
        remote_ip: '198.51.100.88',
        geo_source: 'unknown',
        lat: null,
        lng: null,
      }),
    ];

    function Harness() {
      const [selected, setSelected] = useState<MapSessionNode | null>(null);
      return (
        <QueryClientProvider client={queryClient}>
          <MemoryRouter>
            <OfflineTopologyMap
              serverNode={SERVER_NODE}
              nodes={nodes}
              selectedSessionId={selected?.session_id ?? null}
              onSelectSession={setSelected}
            />
            <SessionMapDrawer node={selected} onClose={() => setSelected(null)} />
          </MemoryRouter>
        </QueryClientProvider>
      );
    }

    const { container } = render(<Harness />);

    // Verify offline vector landmasses rendered and ZERO external tile URLs or remote media exist
    expect(WORLD_LANDMASS_PATHS.length).toBeGreaterThan(10);
    expect(container.querySelectorAll('img, iframe, canvas')).toHaveLength(0);
    const htmlWithoutXmlns = container.innerHTML.replace(
      /xmlns="http:\/\/www\.w3\.org\/2000\/svg"/g,
      '',
    );
    expect(htmlWithoutXmlns).not.toMatch(/https?:\/\//i);
    expect(htmlWithoutXmlns).not.toMatch(/openstreetmap|mapbox|tile\.|cartocdn|googleapis/i);

    // Verify LAN / Unknown panel groups both sessions
    const lanPanel = screen.getByTestId('lan-unknown-panel');
    expect(within(lanPanel).getByText('LAN 1')).toBeInTheDocument();
    expect(within(lanPanel).getByText('未知 1')).toBeInTheDocument();
    expect(within(lanPanel).getByText('机房内网机')).toBeInTheDocument();
    expect(within(lanPanel).getByText('未知定位机')).toBeInTheDocument();

    // Click the Shanghai cluster bubble (2 sessions: 1 online / 2 total)
    const clusterEl = screen.getByRole('button', { name: /Shanghai 聚类节点，在线 1\/2/ });
    await user.click(clusterEl);

    const popover = screen.getByTestId('cluster-session-popover');
    expect(within(popover).getByText('华东产线-设备1')).toBeInTheDocument();
    expect(within(popover).getByText('华东产线-设备2')).toBeInTheDocument();

    // Click session in cluster popover -> opens detail drawer
    await user.click(within(popover).getByText('华东产线-设备1'));

    const drawer = screen.getByTestId('session-map-drawer');
    expect(within(drawer).getByText('华东产线-设备1')).toBeInTheDocument();
    expect(within(drawer).getByText('PLC网关A')).toBeInTheDocument();
    expect(within(drawer).getByRole('button', { name: /强制断开/ })).toBeInTheDocument();
    expect(within(drawer).getByRole('link', { name: /查看完整详情/ })).toHaveAttribute(
      'href',
      '/sessions/s-sh-1',
    );
  });
});
