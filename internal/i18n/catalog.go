package i18n

// catalog maps a Spanish text (or format string) to its English version. Verbs must match, in number and type.
// Each area adds its entries from its own file.
var catalog = map[string]string{}

func add(m map[string]string) {
	for k, v := range m {
		catalog[k] = v
	}
}
