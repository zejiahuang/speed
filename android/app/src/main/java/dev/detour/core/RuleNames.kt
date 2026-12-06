package dev.detour.core

/**
 * The name forms root mode's two halves — the hosts file and the DNS responder —
 * have to agree on.
 *
 * A rule document stores **match patterns**, not hostnames: `*.example.com` is a
 * rule for a whole subtree, and the kernel resolves it by walking labels. The
 * hosts file and a DNS answer can express neither wildcards nor label walks:
 *
 * * a hosts line `127.0.0.2 *.example.com` matches the literal string `*`, so
 *   every name the rule was written for resolves to its real address instead;
 * * a DNS question is a hostname and can never equal a pattern.
 *
 * Both therefore use the pattern's **parent** name (`example.com`) and a suffix
 * walk for the question. This object is that rule, in one place rather than two
 * copies that can drift: `RootHelper.domainsOf` folds the document, and
 * `DnsRedirect` folds and matches with the same functions.
 */
object RuleNames {

    /**
     * The hostname [raw] stands for, or `null` when it cannot be expressed as one.
     *
     * Lower-cased, a leading `*.` or `.` removed, a trailing dot removed. A
     * single-label name is rejected: a rule for `com` would make every `.com`
     * name look covered after the suffix walk, which no source means.
     */
    fun normalize(raw: String): String? {
        var name = raw.trim().lowercase()
        if (name.startsWith("*.")) name = name.substring(2)
        else if (name.startsWith(".")) name = name.substring(1)
        name = name.trimEnd('.')
        if (name.isEmpty() || !name.contains('.')) return null
        if (name.any { it == '*' || it == '/' || it.isWhitespace() }) return null
        return name
    }

    /** [normalize] over a set, dropping everything that is not a hostname. */
    fun normalizeAll(all: Iterable<String>): Set<String> {
        val folded = HashSet<String>()
        for (raw in all) normalize(raw)?.let(folded::add)
        return folded
    }

    /**
     * Whether [name] is covered by a rule in [rules].
     *
     * The label walk mirrors the kernel's lookup: `a.b.example.com` is covered by
     * a rule for `b.example.com` or `example.com`, but not by one for `other.com`.
     * Each step removes at least one label, so this terminates.
     */
    fun owns(rules: Set<String>, name: String): Boolean {
        var candidate = name.lowercase()
        while (true) {
            if (candidate in rules) return true
            val dot = candidate.indexOf('.')
            if (dot < 0) return false
            candidate = candidate.substring(dot + 1)
        }
    }
}
