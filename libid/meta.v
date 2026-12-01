module libid

fn sorted_unique(values &[]string) []string {
	mut sorted := (*values).clone()
	sorted.sort()
	mut out := []string{cap: sorted.len}
	for value in sorted { if out.len == 0 || out.last() != value { out << value.clone() } }
	return out
}

pub fn parse_meta(text &string) Meta {
	mut out := Meta{}
	parse_meta_into(text, mut out)
	return out
}

fn parse_meta_into(text &string, mut out Meta) {
	for line in text.split_into_lines() {
		eq := line.index('=') or { continue }
		key := line[..eq]
		value := line[eq + 1..]
		match key {
			'family' { out.family = value.clone() }
			'toolsets' { out.toolsets = value.fields() }
			'builds' { out.builds = value.fields() }
			'component' { out.component = value.clone() }
			'linked' { out.linked = value.fields() }
			'origin' { out.origin << value.clone() }
			'library' {
				fields := value.fields()
				if fields.len > 0 {
					out.libraries << LibraryBuild{ name: fields[0].clone(), builds: fields[1..].clone() }
				}
			}
			else {}
		}
	}
}

pub fn (m &Meta) text() string {
	mut lines := ['family=${m.family}', 'toolsets=${m.toolsets.join(' ')}',
		'builds=${m.builds.join(' ')}', 'component=${m.component}', 'linked=${m.linked.join(' ')}']
	for library in m.libraries { lines << 'library=${library.name} ${library.builds.join(' ')}' }
	for line in m.origin { lines << 'origin=${line.replace('\n', ' ')}' }
	return lines.join('\n') + '\n'
}

pub fn (mut m Meta) derive() {
	m.linked = sorted_unique(&m.linked)
	m.libraries.sort(a.name < b.name)
	mut builds := []string{}
	mut own_builds := []string{}
	mut all_ucrt := true
	for i in 0 .. m.libraries.len {
		values := sorted_unique(&m.libraries[i].builds)
		m.libraries[i].builds = values.clone()
		builds << values.clone()
		if !m.libraries[i].name.contains('ucrt') {
			own_builds << values.clone()
			all_ucrt = false
		}
	}
	m.builds = sorted_unique(&builds)
	m.toolsets = toolsets_of(&own_builds)
	m.component = if m.family !in ['msvc', 'msvc-arm64'] || m.libraries.len == 0 {
		''
	} else if all_ucrt {
		'ucrt'
	} else {
		'vc'
	}
}

pub fn (mut m Meta) absorb(other &Meta) {
	if m.family.len == 0 { m.family = other.family.clone() }
	for library in other.libraries {
		mut found := -1
		for i in 0 .. m.libraries.len {
			if m.libraries[i].name == library.name {
				found = i
				break
			}
		}
		if found >= 0 {
			m.libraries[found].builds << library.builds.clone()
		} else {
			m.libraries << library.clone()
		}
	}
	for line in other.origin { if line !in m.origin { m.origin << line.clone() } }
	m.linked << other.linked.clone()
	m.derive()
}

pub fn toolsets_of(builds &[]string) []string {
	mut out := []string{}
	for build in builds {
		parts := build.split('.')
		if parts.len >= 2 && parts[0] == '19' && decimal(&parts[1]) {
			out << '14.${parts[1].u32()}'
		}
	}
	return sorted_unique(&out)
}

fn decimal(text &string) bool {
	if text.len == 0 { return false }
	for i in 0 .. text.len { if (*text)[i] < `0` || (*text)[i] > `9` { return false } }
	return true
}
