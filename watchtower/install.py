import frappe

from watchtower.secret_inventory import get_salt


def after_install():
	get_salt()
	if not frappe.in_test:
		frappe.enqueue("watchtower.secret_inventory.refresh", queue="long", enqueue_after_commit=True)
		frappe.enqueue("watchtower.tasks.run_scan", queue="long", enqueue_after_commit=True)
