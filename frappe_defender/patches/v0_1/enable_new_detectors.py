from frappe_defender.install import apply_setting_defaults


def execute():
	"""Switch on the detectors added after this site installed Frappe Defender."""
	apply_setting_defaults()
