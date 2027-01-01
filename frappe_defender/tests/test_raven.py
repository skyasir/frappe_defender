from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import frappe
from frappe.tests import UnitTestCase

from frappe_defender import alerts, checks


class UnitTestRavenDelivery(UnitTestCase):
	def test_posts_as_bot_linked_to_alert(self):
		bot = MagicMock()
		doc = SimpleNamespace(doctype="Security Alert", name="SA-0001")
		with (
			patch.object(frappe, "get_installed_apps", return_value=["frappe", "raven"]),
			patch.object(frappe, "get_doc", return_value=bot) as get_doc,
		):
			alerts._send_raven("frappe-defender-bot", "general", doc, "High alert\n<b>x</b>")
		get_doc.assert_called_once_with("Raven Bot", "frappe-defender-bot")
		kwargs = bot.send_message.call_args.kwargs
		self.assertEqual(kwargs["channel_id"], "general")
		self.assertEqual(kwargs["link_doctype"], "Security Alert")
		self.assertEqual(kwargs["link_document"], "SA-0001")
		# Text is escaped and line breaks become <br>, so an alert subject cannot inject HTML.
		self.assertEqual(kwargs["text"], "High alert<br>&lt;b&gt;x&lt;/b&gt;")

	def test_fails_cleanly_without_raven(self):
		with (
			patch.object(frappe, "get_installed_apps", return_value=["frappe"]),
			patch.object(frappe, "log_error"),
		):
			self.assertEqual(alerts._try(lambda: alerts._send_raven("b", "c", None, "t")), "failed (RuntimeError)")


class UnitTestAlertChannelCheck(UnitTestCase):
	def run_check(self, **values):
		settings = MagicMock(raven_bot=None, raven_channel=None, telegram_chat_id=None)
		settings.get_password.return_value = None
		for k, v in values.items():
			setattr(settings, k, v)
		with patch("frappe_defender.utils.get_settings", return_value=settings):
			return checks.alert_channel()

	def test_email_only_warns(self):
		self.assertEqual(self.run_check().status, "Warn")

	def test_raven_passes(self):
		result = self.run_check(raven_bot="frappe-defender-bot", raven_channel="general")
		self.assertEqual(result.status, "Pass")
		self.assertIn("Raven", result.detail)
