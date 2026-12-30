import { LitElement, html, css, nothing } from "lit";
import { globalStyle } from "../style.js";
import { clearHashQuery, hasFilters, openCustomTimeDialog, setHashQueryParams, timeFilterTooltip } from "../utils.js";
import { ipDialog } from "./ip.js";

const BASE_URL = "#/insights";
const DEFAULT_DAYS = "30";

// Short name, explanation and recommendation for each reason
const REASONS = {
    marked_as_known: [
        "Your sender fails",
        "You configured this as one of your senders, but its mails pass neither SPF nor DKIM for your domain.",
        "Set up SPF or DKIM for your domain at this sender.",
    ],
    own_domain_not_accepted: [
        "Not accepted for DMARC",
        "SPF or DKIM passed for your own domain, but it did not count for DMARC. This is often caused by strict alignment with a sub-domain.",
        "Compare the domain in the sender address with the domains used for SPF and DKIM.",
    ],
    known_server: [
        "Your server fails sometimes",
        "Other mails from this server passed SPF for your domain, but these passed neither SPF nor DKIM.",
        "Find out what else is sending mails from this server and enable DKIM for it.",
    ],
    known_service: [
        "Your service fails sometimes",
        "Other mails from this service passed for your domain, but these did not.",
        "Check the SPF and DKIM settings for your domain at this service. If you do not use it, someone else might be using the same service.",
    ],
    other_domain: [
        "Unknown sender",
        "These mails use your domain as sender address, but they only passed SPF or DKIM for the domain of someone else. This can be a service that was never set up for your domain, a forwarder or an attacker.",
        "If you use this sender, set up SPF or DKIM for your domain. If not, you can hide it with the setting IGNORED_SENDERS.",
    ],
    not_authenticated: [
        "Nothing passed",
        "SPF and DKIM failed and nothing links this sender to your domain.",
        "",
    ],
    reported_as_forwarded: [
        "Forwarded",
        "The receiver recognized these mails as forwarded or as part of a mailing list.",
        "",
    ],
    temporary_error: [
        "Temporary error",
        "The receiver was temporarily not able to check your DNS records. Check your DNS servers if this happens a lot.",
        "",
    ],
    broken_signature: [
        "Probably forwarded",
        "The mails have a DKIM signature of your domain that is normally valid, but these arrived from somewhere else with a broken signature. This usually happens when a forwarder or mailing list changes a mail.",
        "",
    ],
    only_spf_failed: [
        "Passed with DKIM",
        "SPF failed, but the mails still passed DMARC because of a valid DKIM signature. This is normal for forwarded mails.",
        "",
    ],
    passed: ["Passed", "These mails passed DMARC.", ""],
    marked_as_ignored: ["Ignored", "You configured this sender to be ignored.", ""],
};

const POLICY_HELP = {
    none: "Failed mails are only reported, nothing is blocked",
    quarantine: "Failed mails should be moved to the spam folder",
    reject: "Failed mails should be rejected",
};

export class Insights extends LitElement {
    static styles = [globalStyle, css`
        h2 {
            margin-top: 35px;
        }

        details {
            margin-top: 15px;
        }

        summary {
            cursor: pointer;
            font-size: 1.17em;
            font-weight: 700;
        }

        details p {
            margin-bottom: 0px;
        }

        td {
            vertical-align: top;
        }

        .hint {
            color: #6c757d;
            font-size: 90%;
        }

        .badge {
            white-space: nowrap;
        }

        .badge-warning {
            color: black;
        }

        .good {
            border: 1px solid #e0e0e0;
            border-radius: 3px;
            background-color: #efefef;
            padding: 15px;
        }

        .xs-only {
            display: none;
        }

        @media only screen and (max-width: 600px) {
            .xs-only {
                display: block;
            }

            td, th {
                padding-left: 6px;
                padding-right: 6px;
            }

            td {
                overflow-wrap: anywhere;
            }
        }
    `];

    static properties = {
        params: { type: Object },
        data: { state: true },
        failed: { state: true },
    };

    constructor() {
        super();
        this.params = {};
        this.data = null;
        this.failed = false;
    }

    updated(changedProperties) {
        if (changedProperties.has("params")) {
            this.updateInsights();
        }
    }

    async updateInsights() {
        const params = this.params;
        const query = new URLSearchParams();
        if (params.domain) {
            query.set("domain", params.domain);
        }
        if (params.after || params.before) {
            if (params.after) query.set("after", params.after);
            if (params.before) query.set("before", params.before);
        } else if (params.days !== "all") {
            const days = Number(params.days) || Number(DEFAULT_DAYS);
            query.set("after", Math.floor(Date.now() / 1000) - days * 24 * 60 * 60);
        }

        const data = await this.fetchInsights(query);
        if (params !== this.params) {
            return; // Filters changed in the meantime, a newer update is already running
        }
        this.failed = data === null;
        this.data = data;

        // Looking up host names can be slow, so they are added in a second step
        if (data && data.senders.some((sender) => !sender.name)) {
            query.set("host_names", "true");
            const namedData = await this.fetchInsights(query);
            if (namedData && params === this.params) {
                this.data = namedData;
            }
        }
    }

    async fetchInsights(query) {
        try {
            const response = await fetch("insights?" + query);
            return response.ok ? await response.json() : null;
        } catch (error) {
            console.warn("Failed to load insights", error);
            return null;
        }
    }

    sum(values, prop) {
        return values.reduce((sum, value) => sum + value[prop], 0);
    }

    renderVerdict(domain) {
        const next = html`<b>${domain.next_policy}</b>${domain.policy === domain.next_policy ? " for 100% of the mails" : nothing}`;
        switch (domain.verdict) {
            case "enforced":
                return html`<span class="badge badge-positive">Protected</span>
                    The strictest policy is active.`;
            case "ready":
                return html`<span class="badge badge-positive">Ready</span>
                    Your own mails pass. You can switch to ${next}.`;
            case "fix":
                return html`<span class="badge badge-negative">Fix first</span>
                    ${domain.policy === "none" ?
                        "Some of your own mails fail and would be affected by a stricter policy." :
                        "Some of your own mails fail and might not arrive."}`;
            case "check":
                return html`<span class="badge badge-warning">Check first</span>
                    There are unknown senders. Make sure that they are not yours before you switch to ${next}.`;
            case "unused":
                return html`<span class="badge">No own mails</span>
                    None of the mails passed. If you do not send mails with this domain, you can directly use <b>reject</b>.`;
            default:
                return html`<span class="badge">Not enough data</span>
                    The reports only cover ${domain.days} day(s). At least two weeks are needed.`;
        }
    }

    renderPolicy(domain) {
        return html`
            <span class="help" title="${POLICY_HELP[domain.policy]}">${domain.policy}</span>
            ${domain.percentage < 100 ? html`<div class="hint">for ${domain.percentage}% of the mails</div>` : nothing}
            ${domain.subdomain_policy ? html`<div class="hint">Sub-domains: ${domain.subdomain_policy}</div>` : nothing}
        `;
    }

    renderDomains(domains) {
        return html`
            <h2>Ready to Enforce?</h2>
            <table>
                <tr>
                    <th>Domain</th>
                    <th class="help" title="DMARC policy from the latest report">Policy</th>
                    <th>Status</th>
                    <th class="sm-hidden help" title="Number of mails that passed DMARC">Passed</th>
                    <th class="sm-hidden help" title="Number of failed mails that look like your own">Yours, Failed</th>
                    <th class="sm-hidden help" title="Number of failed mails from unknown senders">Unknown</th>
                    <th class="sm-hidden help" title="Number of failed mails where nothing links the sender to the domain">Fake</th>
                    <th class="md-hidden help" title="Number of failed mails that were probably forwarded or had temporary errors">Forwarded</th>
                </tr>
                ${domains.map((domain) => html`<tr>
                    <td><a href="${BASE_URL}" @click=${(e) => { e.preventDefault(); setHashQueryParams(BASE_URL, "domain", domain.domain); }}>${domain.domain}</a></td>
                    <td>${this.renderPolicy(domain)}</td>
                    <td>${this.renderVerdict(domain)}</td>
                    <td class="sm-hidden">${domain.passed}</td>
                    <td class="sm-hidden">${domain.fix}</td>
                    <td class="sm-hidden">${domain.check}</td>
                    <td class="sm-hidden">${domain.fake}</td>
                    <td class="md-hidden">${domain.harmless}</td>
                </tr>`)}
            </table>
        `;
    }

    renderName(sender) {
        if (!sender.name) {
            return sender.ips[0]; // Senders without a name always have a single IP
        }
        return html`${sender.name}
            ${sender.name_source === "dns" ? html`<div class="hint help" title="This name was not verified. The owner of an IP can use any name!">from reverse DNS</div>` : nothing}`;
    }

    renderIps(sender) {
        const max = 3;
        const more = sender.ip_count - Math.min(max, sender.ips.length);
        return html`
            ${sender.ips.slice(0, max).map((ip) => html`
                <div><a href="#" title="Show IP details" @click=${(e) => { e.preventDefault(); ipDialog(ip); }}>${ip}</a></div>
            `)}
            ${more > 0 ? html`<div class="hint" title="${sender.ips.slice(max).join(", ")}">and ${more} more</div>` : nothing}
        `;
    }

    renderResult(sender) {
        return html`
            ${sender.delivered > 0 ? html`<div class="help" title="No DMARC action. The receiver might have used other spam filters.">${sender.delivered} accepted</div>` : nothing}
            ${sender.quarantined > 0 ? html`<div>${sender.quarantined} spam folder</div>` : nothing}
            ${sender.rejected > 0 ? html`<div>${sender.rejected} rejected</div>` : nothing}
        `;
    }

    renderReason(sender, verbose) {
        const [name, text, action] = REASONS[sender.reason] || [sender.reason, "", ""];
        const style = { fix: "badge-negative", check: "badge-warning", healthy: "badge-positive" }[sender.category] || "";
        const badge = html`<span class="badge ${style}" title="${verbose ? "" : text}">${name}</span>`;
        if (!verbose) {
            return badge;
        }
        return html`${badge}<div>${text}</div>${action ? html`<div><b>To do:</b> ${action}</div>` : nothing}`;
    }

    renderSenders(senders, verbose) {
        return html`
            <table>
                <tr>
                    <th>Sender</th>
                    <th class="xs-hidden">Domain</th>
                    <th class="sm-hidden help" title="What the receivers did with the mails">Mails</th>
                    <th class="md-hidden">IPs</th>
                    <th class="md-hidden">Last Seen</th>
                    <th>Reason</th>
                </tr>
                ${senders.map((sender) => html`<tr>
                    <td>${this.renderName(sender)}<div class="hint xs-only">for ${sender.domain}</div></td>
                    <td class="xs-hidden">${sender.domain}</td>
                    <td class="sm-hidden">${this.renderResult(sender)}</td>
                    <td class="md-hidden">${this.renderIps(sender)}</td>
                    <td class="md-hidden">${new Date(sender.last_seen * 1000).toLocaleDateString()}</td>
                    <td>${this.renderReason(sender, verbose)}</td>
                </tr>`)}
            </table>
        `;
    }

    renderGroup(title, description, senders) {
        if (senders.length === 0) {
            return nothing;
        }
        return html`
            <details>
                <summary>${title} (${this.sum(senders, "count")} mails)</summary>
                <p>${description}</p>
                ${this.renderSenders(senders, false)}
            </details>
        `;
    }

    renderContent() {
        if (this.failed) {
            return html`<p>Failed to load the data.</p>`;
        }
        if (!this.data) {
            return html`<p class="faded">Loading...</p>`;
        }
        if (this.data.domains.length === 0) {
            return html`<p>No DMARC reports found.</p>`;
        }

        const group = (category) => this.data.senders.filter((sender) => sender.category === category);
        const attention = [...group("fix"), ...group("check")];
        const fakes = group("fake");
        const accepted = this.sum(fakes, "delivered");
        return html`
            <h2>Needs Attention</h2>
            ${attention.length > 0 ? this.renderSenders(attention, true) : html`
                <div class="good"><span class="badge badge-positive">All good</span> There is nothing you need to take care of.</div>
            `}
            ${this.renderDomains(this.data.domains)}
            <h2>Everything Else</h2>
            ${this.renderGroup("Fake Senders", html`
                Nothing links these senders to your domains, so there is nothing to fix.
                ${accepted > 0 ? html`${accepted} of the mails were accepted by the receivers. A stricter policy helps to block them.` : "All of them were blocked."}
            `, fakes)}
            ${this.renderGroup("Forwarded or Harmless", "These failures are normal. There is nothing to do.", group("harmless"))}
            ${this.renderGroup("Passed", "These mails passed without any issues.", group("healthy"))}
            ${this.renderGroup("Ignored", "Failed mails from senders that you configured to be ignored.", group("ignored"))}
            <p class="hint">
                The senders are sorted automatically with the information from the DMARC reports.
                The reports do not contain enough details to always be right, so check the reason before you change something.
            </p>
        `;
    }

    render() {
        const customTime = Boolean(this.params.before || this.params.after);
        const days = ["7", "180", "365", "all"].includes(this.params.days) ? this.params.days : DEFAULT_DAYS;
        const timeItem = (value, displayName) => ({ value, displayName, selected: !customTime && days === (value || DEFAULT_DAYS) });
        return html`
            <h1>Insights</h1>
            <div>
                Filters:
                <drv-dropdown-select class="ml" title="Domain"
                    .items="${[
                        { value: "", displayName: "All", selected: !this.params.domain },
                        ...(this.data?.all_domains || []).map(domain => ({
                            value: domain,
                            displayName: domain,
                            selected: this.params.domain === domain,
                        })),
                    ]}"
                    .onChange="${(value) => setHashQueryParams(BASE_URL, "domain", value)}"></drv-dropdown-select>
                <drv-dropdown-select title="Time" .tooltip="${timeFilterTooltip(this.params.after, this.params.before)}"
                    .items="${[
                        timeItem("", "Last month"),
                        timeItem("7", "Last week"),
                        timeItem("180", "Last 6 months"),
                        timeItem("365", "Last year"),
                        timeItem("all", "All"),
                        { value: "custom", displayName: "Custom...", selected: customTime },
                    ]}"
                    .onChange="${(value) => value === "custom" ? openCustomTimeDialog(this.params.before, this.params.after, BASE_URL) : setHashQueryParams(BASE_URL, "days", value)}"></drv-dropdown-select>
                <button class="button" ?disabled="${!hasFilters()}" @click="${clearHashQuery}">Clear</button>
            </div>
            ${this.renderContent()}
        `;
    }
}

customElements.define("drv-insights", Insights);
