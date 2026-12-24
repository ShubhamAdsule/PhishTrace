import type { GraphData } from './api/types.ts'

export interface Point {
  x: number
  y: number
}

/** Breadth-first tree from the investigation node: who each node hangs from. */
export function spanningTree(graph: GraphData): Map<string, string[]> {
  const next = new Map<string, string[]>()
  for (const e of graph.edges) {
    next.set(e.source, [...(next.get(e.source) ?? []), e.target])
    next.set(e.target, [...(next.get(e.target) ?? []), e.source])
  }
  const children = new Map<string, string[]>()
  const seen = new Set<string>()
  // Nodes unreachable from the root start their own branch under it.
  const root = graph.nodes[0]?.id
  if (!root) return children
  const queue = [root]
  seen.add(root)
  for (let i = 0; i < queue.length; i++) {
    const id = queue[i] as string
    const mine = (next.get(id) ?? []).filter((n) => !seen.has(n))
    const unique = [...new Set(mine)]
    for (const n of unique) seen.add(n)
    children.set(id, unique)
    queue.push(...unique)
  }
  for (const node of graph.nodes) {
    if (!seen.has(node.id)) {
      seen.add(node.id)
      children.get(root)?.push(node.id)
    }
  }
  return children
}

export function descendants(tree: Map<string, string[]>, id: string): string[] {
  return (tree.get(id) ?? []).flatMap((child) => [child, ...descendants(tree, child)])
}

export const COLUMN = 225
export const ROW = 44

/** Left-to-right tidy tree. Every leaf gets its own row, so labels cannot collide. */
export function treeLayout(
  tree: Map<string, string[]>,
  root: string,
  hidden: Set<string>,
): Map<string, Point> {
  const points = new Map<string, Point>()
  let row = 0
  const place = (id: string, depth: number): number => {
    const rows = (tree.get(id) ?? [])
      .filter((c) => !hidden.has(c))
      .map((c) => place(c, depth + 1))
    const y = rows.length
      ? ((rows[0] as number) + (rows[rows.length - 1] as number)) / 2
      : row++ * ROW
    points.set(id, { x: depth * COLUMN, y })
    return y
  }
  place(root, 0)
  return points
}
