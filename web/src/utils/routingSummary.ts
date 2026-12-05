export type RoutingProfile = {
  number: number;
  template: boolean;
  filters: string[];
  actions: string[];
  lists: {
    option: string;
    kind: 'include' | 'exclude' | 'auto';
    matched: boolean | null;
    localExclude: boolean;
    complete: boolean;
  }[];
};

/** Evidence of configured rules, not a verdict about a live connection. */
export function summarizeRoutingRules(
  instances: { pid: string; profiles: RoutingProfile[] }[],
) {
  const configured: string[] = [];
  const excluded: string[] = [];
  for (const instance of instances) {
    for (const profile of instance.profiles) {
      // Imports can replace the profile's list settings; do not infer their result.
      if (
        profile.template ||
        profile.filters.some((filter) => filter.startsWith('--import='))
      )
        continue;
      const name = `PID ${instance.pid} · #${profile.number}`;
      if (
        profile.lists.some(
          (list) =>
            list.complete &&
            ((list.kind === 'exclude' && list.matched === true) ||
              (list.kind === 'auto' && list.localExclude)),
        )
      ) {
        excluded.push(name);
        continue;
      }
      if (
        !profile.actions.length ||
        profile.lists.some((list) => !list.complete)
      )
        continue;
      const includes = profile.lists.filter((list) => list.kind !== 'exclude');
      const hosts = includes.filter((list) =>
        list.option.startsWith('hostlist'),
      );
      const ips = includes.filter((list) => list.option.startsWith('ipset'));
      // Repeated lists within a group are alternatives; host and IP groups both apply.
      if (
        includes.length &&
        (!hosts.length || hosts.some((list) => list.matched === true)) &&
        (!ips.length || ips.some((list) => list.matched === true))
      )
        configured.push(name);
    }
  }
  return { configured, excluded };
}
