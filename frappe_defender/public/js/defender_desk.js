// Frappe Defender: live security pop-ups in the desk, for System Managers.
//
// High and Critical alerts open a pop-up with what happened and what to do.
// Medium and Low alerts show a short toast. Alerts raised while nobody was
// signed in are shown once per browser session, on the next page load.
(() => {
	const EVENT = "frappe_defender_alert";
	const SEEN_KEY = "frappe_defender_seen_alerts";
	const INDICATOR = { Critical: "red", High: "orange", Medium: "yellow", Low: "blue" };
	const RANK = { Critical: 3, High: 2, Medium: 1, Low: 0 };

	let dialog = null;
	let shown = null;

	const seen = () => new Set(JSON.parse(sessionStorage.getItem(SEEN_KEY) || "[]"));
	const key = (a) => `${a.name}|${a.version}`;
	function remember(a) {
		const keys = [...seen(), key(a)].slice(-100);
		sessionStorage.setItem(SEEN_KEY, JSON.stringify(keys));
	}

	function rank(a) {
		return a.alert_type === "Possible Attack" ? 10 : RANK[a.severity] || 0;
	}

	function body(a) {
		const esc = frappe.utils.escape_html;
		const meta = [
			a.user ? `${__("User")}: ${esc(a.user)}` : "",
			a.ip_address ? `${__("IP")}: ${esc(a.ip_address)}` : "",
			frappe.datetime.comment_when(a.creation),
		].filter(Boolean);
		const attack = a.alert_type === "Possible Attack";
		return `
			<div class="frappe-defender-popup">
				<div class="${attack ? "text-danger" : ""}" style="font-size: var(--text-lg); font-weight: 600; margin-bottom: 4px;">
					${esc(a.subject || "")}
				</div>
				<div class="text-muted" style="margin-bottom: 12px;">${meta.join(" · ")}</div>
				${
					a.details
						? `<div style="max-height: 50vh; overflow: auto; padding: 12px; border-radius: 8px; background: var(--subtle-fg); line-height: 1.6;">${esc(a.details).replace(/\n/g, "<br>")}</div>`
						: ""
				}
			</div>`;
	}

	function popup(a) {
		// Never cover a bigger alert (an attack, say) with a smaller one; toast that one instead.
		if (dialog && dialog.display && shown && rank(shown) > rank(a)) {
			toast(a);
			return;
		}
		if (dialog && dialog.display) {
			// Opening a modal while another is closing loses the new one, so wait for the close.
			dialog.$wrapper.one("hidden.bs.modal", () => open_dialog(a));
			dialog.hide();
		} else {
			open_dialog(a);
		}
	}

	function open_dialog(a) {
		shown = a;
		dialog = new frappe.ui.Dialog({
			title:
				a.alert_type === "Possible Attack"
					? __("Possible attack on this site")
					: __("{0} security alert", [__(a.severity)]),
			indicator: INDICATOR[a.severity],
			size: "large",
			fields: [{ fieldtype: "HTML", fieldname: "body", options: body(a) }],
			primary_action_label: __("Open Frappe Defender"),
			primary_action() {
				window.location.href = "/defender";
			},
			secondary_action_label: __("Mark as checked"),
			secondary_action() {
				frappe
					.xcall("frappe_defender.api.dashboard.acknowledge", { names: [a.name] })
					.then(() => {
						dialog.hide();
						frappe.show_alert({ message: __("Marked as checked"), indicator: "green" });
					});
			},
		});
		dialog.show();
		try {
			frappe.utils.play_sound("error");
		} catch (e) {
			// Browsers block sound until the user has clicked on the page.
		}
	}

	function toast(a) {
		frappe.show_alert(
			{
				message: `<a href="${a.form_url}">${frappe.utils.escape_html(a.subject || "")}</a>`,
				indicator: INDICATOR[a.severity] || "blue",
			},
			12
		);
	}

	// Alerts often arrive in a burst (an attack raises several at once). Collect them for a
	// moment, pop up the most serious one and toast the rest.
	let batch = [];
	let timer = null;

	function show(a) {
		if (seen().has(key(a))) return;
		remember(a);
		batch.push(a);
		clearTimeout(timer);
		timer = setTimeout(flush, 400);
	}

	function flush() {
		// An attack alert is re-sent as it grows; keep only its latest version.
		const latest = {};
		for (const a of batch) latest[a.name] = a;
		const alerts = Object.values(latest);
		batch = [];
		const top = alerts.reduce((best, a) => (rank(a) >= rank(best) ? a : best), alerts[0]);
		for (const a of alerts) {
			if (a === top && (a.severity === "High" || a.severity === "Critical")) popup(a);
			else toast(a);
		}
	}

	function start() {
		if (!frappe.user || !frappe.user.has_role || !frappe.user.has_role("System Manager")) return;
		frappe.realtime.on(EVENT, show);

		frappe
			.call({ method: "frappe_defender.api.live.pending_popups", type: "GET" })
			.then((r) => {
				// Show only the most serious pending alert, once; the rest are in Frappe Defender.
				const fresh = (r.message || []).filter((a) => !seen().has(key(a)));
				fresh.forEach(remember);
				if (fresh.length) popup(fresh[0]);
			});
	}

	$(document).on("app_ready", start);
})();
