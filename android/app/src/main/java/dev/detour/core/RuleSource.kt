package dev.detour.core

import dev.detour.R
import org.json.JSONArray
import org.json.JSONObject

/**
 * One place the rule document can be fetched from.
 *
 * The list used to be three hard-coded option values (`merged`, `hosts`, `s302`)
 * with the fetch URL baked into [RulesRepository]. Two of those names pointed at
 * the same document — see [RulesRepository]'s class comment — so the settings
 * screen showed one document as two chips, and a fourth source could not be
 * added without a new build. This type replaces all of that with data: a source
 * is a URL plus how it should read, and the set of them lives in [Prefs].
 *
 * ## Built-in versus custom
 *
 * The two built-in sources are **defined in code, not in storage**. [decode]
 * always returns [defaults] first and reads only custom entries from the store,
 * so a built-in's `url` / `mirrors` / `labelRes` / `unavailable` follow the
 * installed version. That is deliberate: the default source has already moved
 * once (off the retired `abhuang` endpoints), and had the URL been persisted,
 * every existing install would have kept fetching a dead host with no way for an
 * update to fix it. Only user-added sources — the ones the app cannot know — are
 * stored.
 *
 * ## The default source and root's pin
 *
 * The default for VPN and proxy mode is [GITHUB_HOSTS_ID], the Mulan PSL v2
 * `maxiaof/github-hosts` document. It contains literal addresses for the GitHub
 * hostnames users expect to work, including `github.com`, API, raw, objects and
 * codeload. [WATT_ID] remains the root pin: it is a Watt Toolkit snapshot,
 * committed as `rules/watt.txt`, whose dial names let root mode re-originate the
 * connections it intercepts.
 *
 * Root mode still does not *follow* the selection: it asks [rootSource] and gets
 * this entry even when the user picked another source, because it is the only
 * document that states an upstream for every name it lists — see [rootSource] for
 * the measurement. VPN and proxy mode use the hosts document by default so a
 * browser's GitHub traffic is owned by the tunnel instead of going direct.
 * Watt remains selectable for users who want its broader accelerator list.
 *
 * ## The third kind: a source that is a file on this device
 *
 * A user-added source used to mean exactly one thing — a URL. [localFile] adds a
 * second: the name of a copy, inside the app's own private directory, of a
 * document the user picked with the system file chooser. It is stored as a
 * *third* kind rather than as "a URL with a `file://` scheme" because every layer
 * below this one would have to grow a scheme check to tell the two apart —
 * [RulesRepository] would have to decide whether to open a socket, and a
 * `file://` URL is also a path a hostile document could point outside the
 * sandbox with. A separate field keeps "fetch this" and "read this" two distinct
 * questions with two distinct answers, and lets [usable] stop depending on [url]
 * for the local case.
 *
 * **The copy, not the original.** The picked file's content is copied into
 * `filesDir/imported-rules/` and named after its own SHA-256. That makes
 * [identity] content-addressed for free — see below — and it means the source
 * survives the original being moved, renamed or revoked, which is the normal
 * fate of a URI grant. The cost is stated in the UI: editing the original does
 * nothing until it is imported again.
 *
 * ## Why `unavailable` still exists with no producer
 *
 * Deleting the retired `s302` source leaves **no built-in that sets
 * [unavailable]**, so the field currently has nothing that turns it on. It is
 * kept anyway, and that is a decision rather than an oversight.
 *
 * Removing it would make [usable] true for every source the app can produce —
 * [decode] drops any stored entry with neither a URL nor a local copy, the
 * add-source dialog rejects an empty URL, and an imported file is usable by
 * construction. A `usable` that is true for every value the app can hold does
 * not shrink the code; it turns a whole chain into dead weight
 * that still has to be maintained: [unavailable]'s own branch in
 * `RuleSourceRow`'s subtitle, the `rules_source_unavailable` string, the "first
 * selectable source" step of `Prefs.selectedSource`'s fallback, and the
 * `enabled = source.usable` guards in `SettingsScreen` and `RulesScreen`. That
 * is five files, and the selection logic among them has been verified on a
 * device. Paying that cost is a larger and riskier change than the one being
 * made here, and "a source that cannot be selected" remains a state the type
 * should be able to express.
 *
 * So it stays, deliberately. Anyone who deletes it has to collect that entire
 * chain with it, not just this declaration.
 */
data class RuleSource(
    val id: String,
    /** Display name for a custom source. Built-ins use [labelRes] instead. */
    val label: String,
    /** The `strings.xml` resource for a built-in's name; `null` for custom. */
    val labelRes: Int? = null,
    /** Where to fetch. Empty means there is nothing to fetch. */
    val url: String,
    /**
     * Extra URLs that can serve this source, tried after [url].
     *
     * A single endpoint is a single point of failure: of the eleven candidate
     * endpoints measured for the default document, eight were already dead. A
     * list of mirrors is the only shape that survives one of them dying, and
     * because every entry serves the *same* document the order is a speed
     * preference, not a correctness one.
     */
    val mirrors: List<String> = emptyList(),
    val builtin: Boolean = false,
    val unavailable: Boolean = false,
    /**
     * The name of this source's copy in `filesDir/imported-rules/`, or `null` for
     * a source that is fetched over the network.
     *
     * A bare file name and never a path: the directory is fixed, and a stored
     * value that could walk out of it (`../`, an absolute path) would turn a
     * hand-edited settings file or backup into a read of anything the app can
     * reach. [decode] rejects such a name outright, so everything downstream may
     * assume a single path segment.
     */
    val localFile: String? = null,
) {
    /** Whether this source is a file on this device rather than an address. */
    val isLocal: Boolean get() = localFile != null

    /**
     * Whether this source can be selected and loaded.
     *
     * Two separate answers live here. A local source has no [url] at all, so a
     * check on the URL alone would mark every imported file un-selectable — the
     * one thing that kind of source exists to be. And a remote source must be
     * `https://`: see the comment on the branch.
     */
    val usable: Boolean get() = when {
        unavailable -> false
        isLocal -> true
        // `https://` only, refused rather than downgraded. The document decides
        // which address every hostname on the device resolves to, so a fetch an
        // intermediary can rewrite is an interception of the whole device — the
        // same argument `Prefs` makes for the DoH endpoint. An `http://` source
        // used to pass here because the check was only "is there a URL at all";
        // that made the scheme the one part of the trust chain nobody verified.
        else -> url.startsWith("https://", ignoreCase = true)
    }

    /** Every URL that can serve this source, in the order they should be tried. */
    val fetchUrls: List<String> get() = if (url.isEmpty()) emptyList() else listOf(url) + mirrors

    /**
     * What the cache sidecar records for this source.
     *
     * The URL, not the [id]: an id is a name the user can delete and re-add, and
     * two different URLs must never share a cache stamp. The URL is the document
     * itself, so it is the honest identity.
     *
     * **[mirrors] is deliberately excluded.** Every mirror serves the same
     * document, so folding the one that happened to answer into the identity
     * would make the cache stamp depend on *which machine won a race*: the first
     * fetch succeeds on a mirror, the second falls back to [url], the two stamps
     * disagree, and a perfectly good cache is thrown away on every load. The
     * identity answers "which document is this", not "which host served it", and
     * only [url] is stable enough to name the document.
     *
     * A local source's identity is its **copy's file name**, which is the
     * SHA-256 of the content. That is the same principle one level stronger: for
     * a local file there is no host at all, and the only thing that can make the
     * document different is its bytes — so naming it after those bytes makes the
     * stamp change exactly when the content does. Re-importing the same file
     * keeps the stamp (and the cache); re-importing an edited one changes both.
     * The `local:` prefix keeps the stamp from ever colliding with a URL.
     */
    val identity: String get() = localFile?.let { "$LOCAL_ID_PREFIX$it" } ?: url

    companion object {
        const val GITHUB_HOSTS_ID = "github-hosts"
        const val HELLOGITHUB_HOSTS_ID = "hellogithub-hosts"

        /**
         * The id of Watt Toolkit's acceleration rule source.
         *
         * It is the document [rootSource] pins root mode to. It is not the
         * VPN/proxy default, which is [GITHUB_HOSTS_ID].
         */
        const val WATT_ID = "watt"

        /**
         * The prefix that marks an [id] — and an [identity] — as belonging to a
         * local copy.
         *
         * A shared constant because the two uses have to agree: the id is what a
         * shell passes to `rules remove:<id>`, and the identity is what the cache
         * sidecar holds. Neither may be mistaken for a URL.
         */
        const val LOCAL_ID_PREFIX = "local:"

        /** The id of the source wrapping the local copy named [fileName]. */
        fun localId(fileName: String): String = "$LOCAL_ID_PREFIX$fileName"

        /**
         * Whether a stored [localFile] value is a bare file name.
         *
         * Checked on the way in from storage, not on the way out, because this is
         * the only place a value this app did not write can enter — a
         * `SharedPreferences` entry or a backup file edited by hand. Everything
         * downstream joins the name onto a fixed directory, so a name carrying a
         * separator or a `..` would resolve *outside* it.
         */
        fun isSafeLocalName(name: String): Boolean =
            name.isNotEmpty() &&
                name.length <= 128 &&
                name != "." && name != ".." &&
                name.none { it == '/' || it == '\\' || it == '\u0000' }

        /**
         * The `maxiaof/github-hosts` document: a plain hosts file with no
         * `# === [x] ===` sections, so it parses to a single `hosts` group. Its
         * shape is described in `RulesRepository`'s class comment, and for the
         * same reason that comment gives, no byte count is recorded here — it
         * tracks a document that changes.
         *
         * This is the default for VPN and proxy mode. The primary URL is a
         * **reverse proxy**, not the upstream raw URL,
         * and that is not a convenience. `raw.githubusercontent.com` is served by
         * GitHub, whose IPv4 addresses are blocked in mainland China, and
         * Android's `HttpURLConnection` does **not** fall back to IPv6 when the A
         * record is unreachable. A direct fetch therefore fails for every user in
         * that network, deterministically. The proxy serves the *same bytes* —
         * measured byte-for-byte identical to upstream — so this changes the
         * transport, not the document.
         */
        private const val GITHUB_HOSTS_URL =
            "https://gh-proxy.com/https://raw.githubusercontent.com/maxiaof/github-hosts/master/hosts"

        /**
         * The other endpoints that serve the same document, tried in this order
         * after [GITHUB_HOSTS_URL].
         *
         * Proxies first, CDNs second: the CDN entries are caches and were measured
         * a day behind on some of their gcore nodes, so a proxy that is live
         * delivers a fresher document. The upstream URL is **last on purpose** —
         * for a mainland user it is the one address that cannot work, but for a
         * user outside China it is the nearest route, and it is the only entry
         * here that is not a mirror, so it is the address we are certain will
         * still name this document if every mirror disappears. The cost of that
         * certainty is one extra connection timeout when nothing else answers.
         */
        private val GITHUB_HOSTS_MIRRORS = listOf(
            "https://fastly.jsdelivr.net/gh/maxiaof/github-hosts@master/hosts",
            "https://cdn.jsdelivr.net/gh/maxiaof/github-hosts@master/hosts",
            "https://raw.githubusercontent.com/maxiaof/github-hosts/master/hosts",
        )

        /**
         * An optional source: `521xueweihan/GitHub520`, served by HelloGitHub.
         *
         * It remains selectable as an alternative to [GITHUB_HOSTS_URL]. Earlier
         * measurements favoured it: more entries, the lowest latency of every
         * candidate (0.10–0.12 s), and a host in Hong Kong (UCloud, AS135377)
         * reachable without a proxy. Those measurements do not remove the licence
         * and expiry risks below, so it is no longer the VPN / proxy default.
         *
         * ## The two risks, stated rather than hidden
         *
         * **The server expires on 2026-12-31.** That is why
         * [HELLOGITHUB_HOSTS_MIRRORS] exists — but it is not a reason to relax.
         * The mirror is another endpoint of the *same* upstream document, so it
         * keeps the document reachable after the Hong Kong host is gone; the
         * primary URL itself will stop working, and someone has to replace it
         * before then. Mirrors downgrade "immediately unusable" to "usable but
         * slower"; they do not make the deadline disappear.
         *
         * **The licence is CC BY-NC-ND 4.0**, *stricter* than the Mulan PSL v2 of
         * [GITHUB_HOSTS_URL]: NC forbids commercial use and ND forbids
         * derivatives. The app's position is that it references the document **by URL
         * at runtime and does not bundle it into the APK** — the download happens
         * on the user's device from the upstream host, so the app is a client of
         * the document rather than a redistributor of it.
         *
         * Its URL must **not** be folded into [GITHUB_HOSTS_MIRRORS] (nor the
         * reverse). The two serve different documents under different licences,
         * and one shared fallback list would silently hand users a document the
         * source label does not name.
         */
        private const val HELLOGITHUB_HOSTS_URL = "https://raw.hellogithub.com/hosts"

        /** Another endpoint for the same GitHub520 document, tried after the primary. */
        private val HELLOGITHUB_HOSTS_MIRRORS = listOf(
            "https://gh-proxy.com/https://raw.githubusercontent.com/521xueweihan/GitHub520/main/hosts",
        )

        /**
         * A GitHub *page* URL names the same file as its raw URL, but only the raw
         * one returns the file. `github.com/<owner>/<repo>/blob/<path>` is what a
         * browser address bar holds, so it is what a person pastes; rewriting it is
         * the difference between a source that works and one that downloads HTML.
         * Anything else is returned trimmed, unjudged.
         */
        private val GITHUB_BLOB =
            Regex("""^https?://github\.com/([^/]+)/([^/]+)/blob/(.+)$""")

        /**
         * The built-in sources, always in this order: the default GitHub hosts
         * document first, then Watt and the optional HelloGitHub document. The
         * order is the order the settings screen
         * lists them, so the default has to be first — it is what a fresh install
         * is already on, and anything above it would make the top row disagree
         * with the selected radio.
         *
         * Watt remains selectable and pinned for root mode because it names an
         * upstream for every entry. The hosts files carry literal addresses and
         * remain useful fallbacks when root mode cannot fetch Watt.
         */
        fun defaults(): List<RuleSource> = listOf(
            RuleSource(
                id = GITHUB_HOSTS_ID,
                label = "",
                labelRes = R.string.rules_source_github_hosts,
                url = GITHUB_HOSTS_URL,
                mirrors = GITHUB_HOSTS_MIRRORS,
                builtin = true,
            ),
            RuleSource(
                id = WATT_ID,
                label = "",
                labelRes = R.string.rules_source_watt,
                url = WATT_URL,
                mirrors = WATT_MIRRORS,
                builtin = true,
            ),
            RuleSource(
                id = HELLOGITHUB_HOSTS_ID,
                label = "",
                labelRes = R.string.rules_source_hellogithub,
                url = HELLOGITHUB_HOSTS_URL,
                mirrors = HELLOGITHUB_HOSTS_MIRRORS,
                builtin = true,
            ),
        )

        /**
         * Watt Toolkit's accelerator list, hosted in this repository: the source
         * pinned by root mode.
         *
         * Root mode hijacks names into a local TLS-terminating proxy — the hosts
         * file points them at [RootHelper.REDIRECT_ADDRESS] and an iptables rule
         * sends port 443 to the proxy — so the proxy has to **re-originate** every
         * connection it terminates. A rule source is therefore usable in root mode
         * only if it says, per domain, where that connection should go.
         *
         * The `/3` document that used to be the source is gone: its host
         * `abhuang.dpdns.org` has **no DNS records at all** (A, AAAA and CNAME are
         * all empty), so it cannot be fetched by anything. The
         * `tools/make-watt-rules.py` script now reads Watt Toolkit's public anonymous
         * accelerator feed into `rules/watt.txt`: coarse dial rows for every data
         * plane plus an ordered policy directive interpreted only by the root-mode
         * HTTP/1.1 reverse proxy. A scheduled workflow refreshes that snapshot daily;
         * every install still fetches the committed file from this repository.
         *
         * ```text
         * steamstore-a.akamaihd.net<TAB>store.steampowered.com
         * ```
         *
         * The first field is a **name or public address** supplied by the official
         * rule. `watt-rules` reads a non-IP first field as a dial name, so the proxy
         * gets an address that resolves from this network. Local and Redirect rules,
         * path-scoped overrides, FakeServerName and FakeUserAgent are carried in the
         * separate policy; they never alter VPN or proxy mode. IgnoreSSL provenance
         * only documents a matched rule, and ServerAccelerate is not implemented.
         *
         * **The name is also what the origin has to be asked for.** Measured against
         * one edge address: the client's own name gave `rc=35`, the target name gave
         * `200` / 14399 bytes. That is why the kernel keeps the pairing between an
         * address and the name that produced it — see `Plan::dial_addresses`.
         *
         * The snapshot is a conservative projection of Watt's current rules, not
         * everything the official client can do. The two hosts sources stay
         * selectable, and stay root mode's fallbacks, because they carry literal
         * addresses.
         */
        private const val WATT_URL =
            "https://gh-proxy.com/https://raw.githubusercontent.com/zejiahuang/speed/main/rules/watt.txt"

        /**
         * Mirrors of [WATT_URL]. Same transport argument as [GITHUB_HOSTS_MIRRORS]:
         * the primary is the reverse proxy, the rest are the same bytes over other
         * CDNs. The snapshot is in this repository, so a refresh needs a push, not a
         * release.
         */
        private val WATT_MIRRORS = listOf(
            "https://fastly.jsdelivr.net/gh/zejiahuang/speed@main/rules/watt.txt",
            "https://cdn.jsdelivr.net/gh/zejiahuang/speed@main/rules/watt.txt",
            "https://raw.githubusercontent.com/zejiahuang/speed/main/rules/watt.txt",
        )

        /**
         * The source root mode loads, whatever is selected elsewhere.
         *
         * It is the [WATT_ID] entry from [defaults]. The pin is intentionally
         * independent from the VPN/proxy default: root mode needs Watt's dial names
         * and upstream pairings, while a fresh install selects the literal GitHub
         * addresses in [GITHUB_HOSTS_ID]. Root does not follow a later selection,
         * and the two modes may load different documents by design.
         */
        fun rootSource(): RuleSource = defaults().first { it.id == WATT_ID }

        /**
         * The source [mode] will load: [rootSource] in root mode, [selected] in the
         * other two.
         *
         * **The mode is a parameter rather than read from [Prefs].** Two layers ask
         * this question and they must not be able to answer it differently — the
         * service asks it about the mode it was *told to start*, and the screens ask
         * it about the mode that is *running* (`KernelState.status.mode`, which is
         * also what the connect button passes on). Taking the mode as an argument is
         * what makes that one rule instead of two implementations of it; a version
         * that read the stored setting would be a third opinion.
         */
        fun forMode(mode: KernelState.Mode, selected: RuleSource): RuleSource =
            if (mode == KernelState.Mode.ROOT) rootSource() else selected

        /**
         * The sources root mode tries, in order.
         *
         * The Watt document first, because it is the only one that ships an
         * upstream for every name it lists. It is a snapshot fetched over mirror
         * hosts, though, and the root install cannot start at all without a
         * document — so the selected source, then the first other built-in, are
         * kept as fallbacks. Both hosts files already carry literal addresses;
         * coverage is narrower than the Watt list, but a working mode beats a
         * refused one.
         *
         * The caller decides whether a candidate is actually *usable* (a hosts
         * file written for a desktop-side proxy resolves everything to loopback
         * and intercepts nothing) — see `RulesRepository.loadRoot`.
         */
        fun rootCandidates(selected: RuleSource): List<RuleSource> {
            val pinned = rootSource()
            val candidates = linkedSetOf(pinned)
            if (selected.id != pinned.id) candidates.add(selected)
            // The last resort has to be a different built-in from both the pin and
            // the selection, or selecting a custom source would leave Watt's entry
            // as the only candidate and lose the hosts fallback entirely.
            defaults()
                .firstOrNull { it.id != pinned.id && it.id != selected.id }
                ?.let(candidates::add)
            return candidates.toList()
        }

        /**
         * Serialise the user-added sources. Built-ins are skipped — see the class
         * comment for why they must not be frozen into storage.
         *
         * `local_file` is written only when there is one, so a fetched source's
         * entry keeps the shape every earlier build wrote and reads back
         * unchanged.
         */
        fun encode(sources: List<RuleSource>): String {
            val array = JSONArray()
            for (source in sources) {
                if (source.builtin) continue
                val entry = JSONObject()
                    .put("id", source.id)
                    .put("label", source.label)
                    .put("url", source.url)
                source.localFile?.let { entry.put("local_file", it) }
                array.put(entry)
            }
            return array.toString()
        }

        /**
         * The built-ins, plus whatever custom sources were stored.
         *
         * Malformed or absent JSON yields [defaults] alone rather than throwing:
         * this runs on the path that builds the settings screen, and a corrupt
         * list must not be able to stop the app from showing its own sources.
         *
         * A local entry is kept only if its `local_file` is a bare file name (see
         * [isSafeLocalName]) **and** it has no URL: the two are alternatives, and
         * an entry carrying both is a document this app never wrote. Dropping it
         * is the same call the "no URL" rule below makes — a source that cannot be
         * read is a row that can only disappoint.
         */
        fun decode(json: String?): List<RuleSource> {
            if (json.isNullOrBlank()) return defaults()
            val custom = runCatching {
                val array = JSONArray(json)
                (0 until array.length()).mapNotNull { index ->
                    val entry = array.optJSONObject(index) ?: return@mapNotNull null
                    val url = entry.optString("url").trim()
                    val localFile = entry.optString("local_file").trim().ifEmpty { null }
                    if (localFile != null && !isSafeLocalName(localFile)) return@mapNotNull null
                    if (localFile != null && url.isNotEmpty()) return@mapNotNull null
                    // A source with neither an address nor a local copy can never
                    // be loaded, so storing one would only ever produce an
                    // un-selectable row.
                    if (url.isEmpty() && localFile == null) return@mapNotNull null
                    RuleSource(
                        id = entry.optString("id").ifEmpty {
                            localFile?.let { localId(it) } ?: "custom:$url"
                        },
                        label = entry.optString("label"),
                        url = url,
                        localFile = localFile,
                    )
                }
            }.getOrNull() ?: return defaults()
            return defaults() + custom
        }

        /** Rewrite a GitHub blob URL to its raw equivalent; otherwise trim. */
        fun normalizeUrl(input: String): String {
            val trimmed = input.trim()
            val match = GITHUB_BLOB.matchEntire(trimmed) ?: return trimmed
            val (owner, repo, path) = match.destructured
            return "https://raw.githubusercontent.com/$owner/$repo/$path"
        }
    }
}
