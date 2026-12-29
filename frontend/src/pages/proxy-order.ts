import type { ProxyGroup } from '../types'

const isTest = (group: ProxyGroup) => /url-?test/i.test(group.type)

// Keep a selector and its own automatic option in the same row.
// A shared automatic option referenced by other selectors is shown only once.
export function orderProxyGroups(groups: ProxyGroup[]) {
  const byName = new Map(groups.map(group => [group.name, group]))
  const paired = new Set<ProxyGroup>()
  for (const group of groups) {
    if (!/^(select|selector)$/i.test(group.type)) continue
    const auto = byName.get(group.name + '-AUTO')
    if (auto && isTest(auto) && group.options?.some(option => option.name === auto.name)) {
      paired.add(group)
      paired.add(auto)
    }
  }
  const rest = groups.filter(group => !paired.has(group))
  return {
    ordered: [...paired, ...rest.filter(isTest), ...rest.filter(group => !isTest(group))],
    paired,
  }
}
