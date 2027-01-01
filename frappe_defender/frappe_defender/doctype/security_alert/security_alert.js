// Copyright (c) 2026, Yasir Shaikh and contributors
// For license information, please see license.txt

frappe.ui.form.on("Security Alert", {
	refresh(frm) {
		frm.add_custom_button(__("Open Frappe Defender"), () => (window.location.href = "/defender/alerts"));
		frappe.xcall("frappe_defender.api.report.get_report_draft", { alert: frm.doc.name }, "GET").then((draft) => {
			if (!draft.on_frappe_cloud) return;
			frm.add_custom_button(__("Report to Frappe"), () => show_report(frm, draft));
		});
	},
});

function show_report(frm, draft) {
	const d = new frappe.ui.Dialog({
		title: __("Report to Frappe"),
		size: "large",
		fields: [
			{ fieldtype: "Data", fieldname: "subject", label: __("Subject"), default: draft.subject, read_only: 1 },
			{ fieldtype: "Small Text", fieldname: "body", label: __("Report"), default: draft.body },
			{
				fieldtype: "HTML",
				options: `<p class="text-muted small">${__(
					"The report is copied for you. Paste it into the ticket description. Never paste passwords, API keys or encryption keys.",
				)}</p>`,
			},
		],
		primary_action_label: __("Copy report and open support portal"),
		primary_action(values) {
			frappe.utils.copy_to_clipboard(values.body);
			const tab = window.open(draft.portal_url, "_blank");
			if (tab) tab.opener = null;
			frappe
				.xcall("frappe_defender.api.report.mark_reported", { alert: frm.doc.name })
				.then(() => frm.reload_doc());
			d.hide();
		},
		secondary_action_label: __("Email security@frappe.io"),
		secondary_action() {
			window.location.href = draft.mailto;
		},
	});
	d.show();
}
