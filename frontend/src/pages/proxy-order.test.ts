import { expect, it } from 'vitest'
import { orderProxyGroups } from './proxy-order'

const auto = { name: 'A-AUTO', type: 'URLTest' }
const parent = { name: 'A', type: 'Selector', options: [auto] }
const other = { name: 'B', type: 'Selector', options: [auto] }
const region = { name: 'A-DE', type: 'url-test' }

it('places the parent beside its own automatic option before other tests', () => {
  const groups = [other, region, auto, parent]
  expect([...orderProxyGroups(groups).paired]).toEqual([parent, auto])
  expect(orderProxyGroups(groups).ordered).toEqual([parent, auto, region, other])
  expect(groups).toEqual([other, region, auto, parent])
})

it('keeps unrelated tests first when a matching name is not an option', () => {
  const unrelated = { ...parent, options: [] }
  expect(orderProxyGroups([unrelated, region, auto]).ordered).toEqual([region, auto, unrelated])
})
