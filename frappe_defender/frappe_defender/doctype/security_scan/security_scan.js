// Copyright (c) 2026, Yasir Shaikh and contributors
// For license information, please see license.txt

const STATUS_COLOR = { Pass: "green", Warn: "orange", Fail: "red" };

frappe.ui.form.on("Security Scan", {
	refresh(frm) {
		const color = { Good: "green", "Needs Attention": "orange", "At Risk": "red" }[frm.doc.rating];
		frm.page.set_indicator(`${frm.doc.score}% · ${__(frm.doc.rating)}`, color);

		const todo = (frm.doc.items || []).filter((row) => row.status !== "Pass");
		if (todo.length) {
			const html = todo
				.map(
					(row) => `<div class="mb-3">
						<span class="indicator-pill ${STATUS_COLOR[row.status]}">${__(row.status)}</span>
						<b class="ml-2">${frappe.utils.escape_html(row.check)}</b>
						<span class="text-muted">· ${__(row.severity)}</span>
						<div class="mt-1">${frappe.utils.escape_html(row.detail || "")}</div>
						<div class="text-muted">${frappe.utils.escape_html(row.how_to_fix || "")}
						${row.fix_route ? `<a href="${encodeURI(row.fix_route)}">${__("Fix it")} →</a>` : ""}</div>
					</div>`,
				)
				.join("");
			frm.dashboard.set_headline_alert(
				`<div><b>${__("{0} things to fix", [todo.length])}</b></div>${html}`,
				"yellow",
			);
		} else {
			frm.dashboard.set_headline_alert(__("Every check passed."), "green");
		}

		frm.add_custom_button(__("Scan Again"), () =>
			frappe
				.call({ method: "frappe_defender.tasks.scan_now", type: "POST", freeze: true })
				.then((r) => frappe.set_route("Form", "Security Scan", r.message)),
		);
	},
});
