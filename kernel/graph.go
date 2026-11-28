// Package kernel implements an offline verification kernel for merging
// security-labelled synthetic fragments and checking content-scoped
// downgrade approvals.
//
// The package is deliberately dependency free: it uses only the Go standard
// library so that it can run on an air-gapped Windows host.
package kernel

import (
	"fmt"
	"sort"
	"strings"
)

// Edge is a directed relation edge From -> To.
//
// For the level order an edge a -> b means "a is at most as restricted as b"
// (a <= b). For category entailment an edge a -> b means "clearance for a
// entails clearance for b".
type Edge struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// sortedUnique returns a sorted copy of ss with duplicates removed.
func sortedUnique(ss []string) []string {
	seen := make(map[string]bool, len(ss))
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// buildIndex maps node names to dense indices following the sorted order.
func buildIndex(nodes []string) map[string]int {
	idx := make(map[string]int, len(nodes))
	for i, n := range nodes {
		idx[n] = i
	}
	return idx
}

// computeAdj builds a deduplicated adjacency list, dropping edges whose
// endpoints are not present in idx.
func computeAdj(n int, edges []Edge, idx map[string]int) [][]int {
	adj := make([][]int, n)
	seen := make(map[[2]int]bool, len(edges))
	for _, e := range edges {
		a, aok := idx[e.From]
		b, bok := idx[e.To]
		if !aok || !bok {
			continue
		}
		k := [2]int{a, b}
		if seen[k] {
			continue
		}
		seen[k] = true
		adj[a] = append(adj[a], b)
	}
	for i := range adj {
		sort.Ints(adj[i])
	}
	return adj
}

// computeReach returns the reflexive transitive closure of adj.
func computeReach(n int, adj [][]int) [][]bool {
	reach := make([][]bool, n)
	for i := 0; i < n; i++ {
		row := make([]bool, n)
		row[i] = true
		stack := []int{i}
		for len(stack) > 0 {
			u := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			for _, v := range adj[u] {
				if !row[v] {
					row[v] = true
					stack = append(stack, v)
				}
			}
		}
		reach[i] = row
	}
	return reach
}

// findPath returns a shortest node-index path from src to dst inclusive, or
// nil when dst is not reachable.
func findPath(adj [][]int, src, dst int) []int {
	if src == dst {
		return []int{src}
	}
	n := len(adj)
	prev := make([]int, n)
	for i := range prev {
		prev[i] = -1
	}
	prev[src] = src
	queue := []int{src}
	for len(queue) > 0 {
		u := queue[0]
		queue = queue[1:]
		for _, v := range adj[u] {
			if prev[v] != -1 {
				continue
			}
			prev[v] = u
			if v == dst {
				var rev []int
				for x := dst; x != src; x = prev[x] {
					rev = append(rev, x)
				}
				rev = append(rev, src)
				for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
					rev[i], rev[j] = rev[j], rev[i]
				}
				return rev
			}
			queue = append(queue, v)
		}
	}
	return nil
}

// stronglyConnected returns the strongly connected components of adj and a
// component id per node.
func stronglyConnected(n int, adj [][]int) ([][]int, []int) {
	visited := make([]bool, n)
	order := make([]int, 0, n)
	var dfs func(int)
	dfs = func(u int) {
		visited[u] = true
		for _, v := range adj[u] {
			if !visited[v] {
				dfs(v)
			}
		}
		order = append(order, u)
	}
	for i := 0; i < n; i++ {
		if !visited[i] {
			dfs(i)
		}
	}

	radj := make([][]int, n)
	for u := 0; u < n; u++ {
		for _, v := range adj[u] {
			radj[v] = append(radj[v], u)
		}
	}

	comp := make([]int, n)
	for i := range comp {
		comp[i] = -1
	}
	var comps [][]int
	var rdfs func(int, int)
	rdfs = func(u, c int) {
		comp[u] = c
		comps[c] = append(comps[c], u)
		for _, v := range radj[u] {
			if comp[v] == -1 {
				rdfs(v, c)
			}
		}
	}
	cid := 0
	for i := len(order) - 1; i >= 0; i-- {
		u := order[i]
		if comp[u] == -1 {
			comps = append(comps, nil)
			rdfs(u, cid)
			cid++
		}
	}
	return comps, comp
}

// cycleWitnesses derives witness cycles (as node-name paths whose first and
// last element are equal) and a per-node cyclic flag.
//
// A node is cyclic when it has a self loop or belongs to a non-trivial
// strongly connected component.
func cycleWitnesses(n int, adj [][]int, names []string, comps [][]int, comp []int) ([][]string, []bool) {
	cyclic := make([]bool, n)
	seen := make(map[string]bool)
	var cycles [][]string

	for u := 0; u < n; u++ {
		for _, v := range adj[u] {
			if v == u {
				cyclic[u] = true
				key := names[u] + "->" + names[u]
				if !seen[key] {
					seen[key] = true
					cycles = append(cycles, []string{names[u], names[u]})
				}
				break
			}
		}
	}

	for _, c := range comps {
		if len(c) < 2 {
			continue
		}
		sort.Ints(c)
		for _, node := range c {
			cyclic[node] = true
		}
		u := c[0]
		found := false
		for _, v := range c[1:] {
			p1 := findPath(adj, u, v)
			if p1 == nil {
				continue
			}
			p2 := findPath(adj, v, u)
			if p2 == nil {
				continue
			}
			cyc := append([]int{}, p1...)
			cyc = append(cyc, p2[1:]...)
			namesPath := make([]string, len(cyc))
			for i, x := range cyc {
				namesPath[i] = names[x]
			}
			key := strings.Join(namesPath, ">")
			if !seen[key] {
				seen[key] = true
				cycles = append(cycles, namesPath)
			}
			found = true
			break
		}
		_ = found
	}

	sort.Slice(cycles, func(i, j int) bool {
		return strings.Join(cycles[i], ">") < strings.Join(cycles[j], ">")
	})
	return cycles, cyclic
}

// tableToBits encodes a boolean matrix as rows of '0'/'1' characters.
func tableToBits(t [][]bool) []string {
	out := make([]string, len(t))
	for i, row := range t {
		b := make([]byte, len(row))
		for j, v := range row {
			if v {
				b[j] = '1'
			} else {
				b[j] = '0'
			}
		}
		out[i] = string(b)
	}
	return out
}

// bitsToTable decodes rows of '0'/'1' characters into a boolean matrix.
func bitsToTable(n int, rows []string) ([][]bool, error) {
	if len(rows) != n {
		return nil, fmt.Errorf("relation table has %d rows, want %d", len(rows), n)
	}
	out := make([][]bool, n)
	for i, row := range rows {
		if len(row) != n {
			return nil, fmt.Errorf("relation row %d has length %d, want %d", i, len(row), n)
		}
		out[i] = make([]bool, n)
		for j := 0; j < n; j++ {
			switch row[j] {
			case '0':
			case '1':
				out[i][j] = true
			default:
				return nil, fmt.Errorf("relation row %d has invalid character %q", i, row[j])
			}
		}
	}
	return out, nil
}

// validateTable checks that t is a reflexive, antisymmetric, transitive
// relation over n nodes whose generating edges are all contained in t.
func validateTable(n int, t [][]bool, edges []Edge, idx map[string]int) []string {
	var problems []string
	if len(t) != n {
		return []string{fmt.Sprintf("matrix has %d rows, want %d", len(t), n)}
	}
	for i := 0; i < n; i++ {
		if len(t[i]) != n {
			return []string{fmt.Sprintf("matrix row %d has length %d, want %d", i, len(t[i]), n)}
		}
		if !t[i][i] {
			problems = append(problems, fmt.Sprintf("relation is not reflexive at node %d", i))
		}
	}
	for i := 0; i < n; i++ {
		for j := 0; j < n; j++ {
			if i != j && t[i][j] && t[j][i] {
				problems = append(problems, fmt.Sprintf("relation is not antisymmetric on (%d,%d)", i, j))
			}
			if !t[i][j] {
				continue
			}
			for k := 0; k < n; k++ {
				if t[j][k] && !t[i][k] {
					problems = append(problems, fmt.Sprintf("relation is not transitive: %d<=%d, %d<=%d but not %d<=%d", i, j, j, k, i, k))
					if len(problems) > 32 {
						return problems
					}
				}
			}
		}
	}
	for _, e := range edges {
		a, aok := idx[e.From]
		b, bok := idx[e.To]
		if !aok || !bok {
			problems = append(problems, fmt.Sprintf("edge references unknown node: %s -> %s", e.From, e.To))
			continue
		}
		if !t[a][b] {
			problems = append(problems, fmt.Sprintf("edge %s -> %s is missing from relation table", e.From, e.To))
		}
	}
	return dedupeStrings(problems)
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// edgeSet builds a lookup from "from>to" to true.
func edgeSet(edges []Edge) map[string]bool {
	m := make(map[string]bool, len(edges))
	for _, e := range edges {
		m[e.From+">"+e.To] = true
	}
	return m
}

// validateCyclePath checks that path starts and ends at the same node, has
// length at least two, and every consecutive step is a declared edge.
func validateCyclePath(path []string, edges map[string]bool) error {
	if len(path) < 2 {
		return fmt.Errorf("cycle witness too short: %v", path)
	}
	if path[0] != path[len(path)-1] {
		return fmt.Errorf("cycle witness does not close: %v", path)
	}
	for i := 0; i+1 < len(path); i++ {
		if !edges[path[i]+">"+path[i+1]] {
			return fmt.Errorf("cycle witness step %q -> %q is not a declared edge", path[i], path[i+1])
		}
	}
	return nil
}
