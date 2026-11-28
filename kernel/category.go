package kernel

import "sort"

// Category is an named entailment domain. Categories are only comparable
// inside the same Domain, so the word "SECRET" in the HR domain and the word
// "SECRET" in the Finance domain are different concepts even when they share a
// spelling. Each domain has its own entailment relation, and that relation
// must be acyclic.
type Category struct {
	Name   string `json:"name"`
	Domain string `json:"domain"`
}

func (c Category) key() string { return c.Domain + "\x00" + c.Name }

// CategoryDomain is the entailment relation for a single domain.
type CategoryDomain struct {
	Domain string   `json:"domain"`
	Nodes  []string `json:"nodes"`
	Edges  []Edge   `json:"edges"`

	names      []string
	idx        map[string]int
	adj        [][]int
	closure    [][]bool
	closureSet []map[string]bool
	cycle      [][]string
	cyclic     map[string]bool
}

// CategoryHierarchy is the collection of category domains.
type CategoryHierarchy struct {
	Domains []*CategoryDomain `json:"domains"`
}

// NewCategoryHierarchy builds each domain and computes its entailment closure
// and any entailment cycles.
func NewCategoryHierarchy(domains []CategoryDomain) *CategoryHierarchy {
	ch := &CategoryHierarchy{}
	for i := range domains {
		d := domains[i]
		d.names = sortedUnique(d.Nodes)
		d.idx = buildIndex(d.names)
		n := len(d.names)
		d.adj = computeAdj(n, d.Edges, d.idx)
		d.closure = computeReach(n, d.adj)
		d.closureSet = make([]map[string]bool, n)
		for a := 0; a < n; a++ {
			m := make(map[string]bool)
			for b := 0; b < n; b++ {
				if d.closure[a][b] {
					m[d.names[b]] = true
				}
			}
			d.closureSet[a] = m
		}
		comps, comp := stronglyConnected(n, d.adj)
		d.cycle, _ = cycleWitnesses(n, d.adj, d.names, comps, comp)
		d.cyclic = make(map[string]bool)
		for a := 0; a < n; a++ {
			for _, b := range d.adj[a] {
				if b == a {
					d.cyclic[d.names[a]] = true
				}
			}
		}
		for _, c := range comps {
			if len(c) >= 2 {
				for _, node := range c {
					d.cyclic[d.names[node]] = true
				}
			}
		}
		ch.Domains = append(ch.Domains, &d)
	}
	return ch
}

// Domain returns the domain with the given name, or nil.
func (ch *CategoryHierarchy) Domain(name string) *CategoryDomain {
	for _, d := range ch.Domains {
		if d.Domain == name {
			return d
		}
	}
	return nil
}

// Cycles returns witness cycles across all domains, tagged with domain names.
// Cycles are a fatal configuration problem: they make entailment
// non-terminating and all derived conclusions untrustworthy.
func (ch *CategoryHierarchy) Cycles() [][]string {
	var out [][]string
	for _, d := range ch.Domains {
		for _, c := range d.cycle {
			tagged := make([]string, len(c))
			for i, n := range c {
				tagged[i] = d.Domain + ":" + n
			}
			out = append(out, tagged)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return joinStrings(out[i], ">") < joinStrings(out[j], ">")
	})
	return out
}

// IsCyclic reports whether a category sits on a cycle in its domain.
func (ch *CategoryHierarchy) IsCyclic(c Category) bool {
	d := ch.Domain(c.Domain)
	if d == nil {
		return false
	}
	return d.cyclic[c.Name]
}

// Known reports whether the category is declared in its domain.
func (ch *CategoryHierarchy) Known(c Category) bool {
	d := ch.Domain(c.Domain)
	if d == nil {
		return false
	}
	_, ok := d.idx[c.Name]
	return ok
}

// Entails reports whether a category set logically entails a category. An
// entailed category must not cross domain boundaries: a category only entails
// categories of the same domain.
func (ch *CategoryHierarchy) Entails(from []Category, want Category) bool {
	for _, c := range from {
		if c.Domain != want.Domain {
			continue
		}
		d := ch.Domain(c.Domain)
		if d == nil {
			continue
		}
		if d.entailsName(c.Name, want.Name) {
			return true
		}
	}
	return false
}

// EntailmentClosure returns the union of every category entailed by from,
// restricted to each category's own domain. Results are returned as canonical
// category keys.
func (ch *CategoryHierarchy) EntailmentClosure(from []Category) []Category {
	seen := make(map[string]bool)
	var out []Category
	add := func(c Category) {
		k := c.key()
		if !seen[k] {
			seen[k] = true
			out = append(out, c)
		}
	}
	for _, c := range from {
		d := ch.Domain(c.Domain)
		if d == nil {
			add(c)
			continue
		}
		i, ok := d.idx[c.Name]
		if !ok {
			add(c)
			continue
		}
		for b := range d.closureSet[i] {
			add(Category{Domain: c.Domain, Name: b})
		}
	}
	sortCategories(out)
	return out
}

func containsCategory(set []Category, c Category) bool {
	for _, x := range set {
		if x.Equal(c) {
			return true
		}
	}
	return false
}

func (d *CategoryDomain) entailsName(from, want string) bool {
	i, ok := d.idx[from]
	if !ok {
		return false
	}
	j, ok := d.idx[want]
	if !ok {
		return false
	}
	return d.closure[i][j]
}

// Equal reports whether two categories are the same concept, i.e. same word
// and same domain.
func (c Category) Equal(o Category) bool {
	return c.Name == o.Name && c.Domain == o.Domain
}

func (c Category) String() string { return c.Domain + ":" + c.Name }

func sortCategories(cs []Category) {
	sort.Slice(cs, func(i, j int) bool {
		if cs[i].Domain != cs[j].Domain {
			return cs[i].Domain < cs[j].Domain
		}
		return cs[i].Name < cs[j].Name
	})
}

func joinStrings(ss []string, sep string) string {
	out := ""
	for i, s := range ss {
		if i > 0 {
			out += sep
		}
		out += s
	}
	return out
}
