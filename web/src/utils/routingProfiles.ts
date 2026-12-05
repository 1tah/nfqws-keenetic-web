export type ConnectionPreset = 'https' | 'quic';
type ProfileList = {
  option: string;
  kind: 'include' | 'exclude' | 'auto';
  matched: boolean | null;
  localExclude: boolean;
  complete: boolean;
  entries?: number;
  byIp?: Record<string, boolean | null> | null;
};
type FilterProfile = {
  number: number;
  template: boolean;
  filters: string[];
  actions: string[];
  lists: ProfileList[];
};
export type ProfileReason =
  | 'template'
  | 'skipped'
  | 'transport'
  | 'port'
  | 'l3'
  | 'l7'
  | 'host_excluded'
  | 'ip_excluded'
  | 'host_missing'
  | 'ip_missing'
  | 'list_unknown'
  | 'empty_list'
  | 'filter_unknown'
  | 'import_unknown'
  | 'earlier_unknown'
  | 'shadowed';
type Verdict = {
  state: 'match' | 'reject' | 'unknown';
  reasons: ProfileReason[];
};

function portMatch(value: string, port: number): boolean | null {
  if (value === '*') return true;
  const parts = value.split(',');
  if (!parts.every((part) => /^\d+(?:-\d+)?$/.test(part))) return null;
  let matches = false;
  for (const part of parts) {
    const [start, end = start] = part.split('-').map(Number);
    if (start < 1 || end > 65535 || start > end) return null;
    if (port >= start && port <= end) matches = true;
  }
  return matches;
}

export function evaluateProfile(
  profile: FilterProfile,
  preset: ConnectionPreset,
  ip: string,
): Verdict {
  if (profile.template) return { state: 'reject', reasons: ['template'] };
  const rejected: ProfileReason[] = [];
  const unknown: ProfileReason[] = [];
  const transport = preset === 'https' ? 'tcp' : 'udp';
  const l7 = preset === 'https' ? 'tls' : 'quic';
  const filters = profile.filters.map((filter) => {
    const equals = filter.indexOf('=');
    return [filter.slice(0, equals), filter.slice(equals + 1)];
  });
  const keys = filters.map(([key]) => key);
  if (keys.includes('--skip')) return { state: 'reject', reasons: ['skipped'] };
  if (
    keys.includes('--diagnostic-unsupported') ||
    filters.some(([key, value]) => key === '--server' && value !== '0')
  )
    return { state: 'unknown', reasons: ['filter_unknown'] };
  // --import can replace filters and lists. No result can be inferred from local values.
  if (keys.includes('--import'))
    return { state: 'unknown', reasons: ['import_unknown'] };
  const hasTransportFilter = keys.some((key) =>
    ['--filter-tcp', '--filter-udp', '--filter-icmp', '--filter-ipp'].includes(
      key,
    ),
  );
  if (hasTransportFilter && !keys.includes(`--filter-${transport}`)) {
    if (keys.includes('--filter-ipp')) unknown.push('filter_unknown');
    else rejected.push('transport');
  }
  for (const [key, value] of filters) {
    if (key === `--filter-${transport}`) {
      const match = portMatch(value, 443);
      if (match === null) unknown.push('filter_unknown');
      else if (!match) rejected.push('port');
    } else if (key === '--filter-l7') {
      if (!value.split(',').includes(l7)) rejected.push('l7');
    } else if (key === '--filter-l3') {
      if (!ip) unknown.push('filter_unknown');
      else if (!['ipv4', 'ipv6'].includes(value))
        unknown.push('filter_unknown');
      else if (value !== (ip.includes(':') ? 'ipv6' : 'ipv4'))
        rejected.push('l3');
    } else if (
      key.startsWith('--filter-') &&
      !['--filter-tcp', '--filter-udp'].includes(key)
    ) {
      unknown.push('filter_unknown');
    }
    // payload/ranges apply inside the selected profile, not to profile selection.
  }
  const valueOf = (list: ProfileList): boolean | null => {
    if (!list.complete) return null;
    if (list.option.startsWith('ipset'))
      return ip ? (list.byIp?.[ip] ?? null) : null;
    return list.matched;
  };
  for (const list of profile.lists) {
    if (list.kind !== 'exclude' && !(list.kind === 'auto' && list.localExclude))
      continue;
    const match =
      list.kind === 'auto' && list.localExclude ? true : valueOf(list);
    if (match === true)
      rejected.push(
        list.option.startsWith('ipset') ? 'ip_excluded' : 'host_excluded',
      );
    else if (match === null) unknown.push('list_unknown');
  }
  for (const group of ['hostlist', 'ipset']) {
    const includes = profile.lists.filter(
      (list) => list.kind !== 'exclude' && list.option.startsWith(group),
    );
    if (!includes.length) continue;
    if (includes.some((list) => valueOf(list) === true)) continue;
    if (includes.some((list) => !list.complete || valueOf(list) === null))
      unknown.push('list_unknown');
    else if (
      includes.some((list) => list.entries === undefined) ||
      includes.reduce((total, list) => total + (list.entries ?? 0), 0) === 0
    )
      unknown.push('empty_list');
    else rejected.push(group === 'hostlist' ? 'host_missing' : 'ip_missing');
  }
  return rejected.length
    ? { state: 'reject', reasons: [...new Set(rejected)] }
    : unknown.length
      ? { state: 'unknown', reasons: [...new Set(unknown)] }
      : { state: 'match', reasons: [] };
}

export function assessRoutingProfiles<T extends FilterProfile>(
  instances: { pid: string; profiles: T[] }[],
  preset: ConnectionPreset,
  ip: string,
) {
  const selected: { pid: string; profile: T; verdict: Verdict }[] = [];
  const uncertain: typeof selected = [];
  const rejected: typeof selected = [];
  for (const instance of instances) {
    let earlierUnknown = false;
    let selectedEarlier = false;
    for (const profile of instance.profiles) {
      const verdict = evaluateProfile(profile, preset, ip);
      const item = { pid: instance.pid, profile, verdict };
      if (!profile.template && selectedEarlier && verdict.state !== 'reject') {
        item.verdict = {
          state: 'reject',
          reasons: ['shadowed', ...verdict.reasons],
        };
        rejected.push(item);
      } else if (verdict.state === 'reject') rejected.push(item);
      else if (verdict.state === 'unknown') {
        earlierUnknown = true;
        uncertain.push(item);
      } else if (earlierUnknown) {
        item.verdict = { state: 'unknown', reasons: ['earlier_unknown'] };
        uncertain.push(item);
      } else {
        selectedEarlier = true;
        selected.push(item);
      }
    }
  }
  return { selected, uncertain, rejected };
}
