import unittest

from backend.app.services.supabase import SupabaseRepository


class ReportMatchingTests(unittest.TestCase):
    def test_philippine_mobile_formats_share_one_canonical_hash(self):
        first = SupabaseRepository.reported_identifier_hashes("gcash", "0917 123 4567")[0]
        second = SupabaseRepository.reported_identifier_hashes("gcash", "+63 917-123-4567")[0]
        third = SupabaseRepository.reported_identifier_hashes("phone", "9171234567")[0]
        self.assertEqual(first, second)
        self.assertEqual(second, third)

    def test_bank_spacing_and_hyphens_do_not_change_canonical_hash(self):
        first = SupabaseRepository.reported_identifier_hashes("bank", "1234-5678-90")[0]
        second = SupabaseRepository.reported_identifier_hashes("bank", "1234 5678 90")[0]
        self.assertEqual(first, second)

    def test_wallet_phone_aliases_are_checked_together(self):
        self.assertEqual(SupabaseRepository.matching_entity_types("maya"), ["gcash", "maya", "phone"])
        self.assertEqual(SupabaseRepository.matching_entity_types("bank"), ["bank"])

    def test_message_paste_extracts_a_mobile_identifier_for_matching(self):
        message = "Send the payment now to Maya number +63 917-123-4567 to avoid cancellation."
        self.assertEqual(SupabaseRepository.extract_reported_identifier("maya", message), "+63 917-123-4567")

    def test_message_paste_extracts_url_for_report_matching(self):
        message = "Your BDO account needs verification at https://bdoph.example/login?offer=1. Do not delay."
        self.assertEqual(SupabaseRepository.extract_reported_identifier("url", message), "https://bdoph.example/login?offer=1")

    def test_message_paste_extracts_an_escaped_url_for_report_matching(self):
        message = r"You may now increase your credit limit: https\://bdoph.me/?Credit.Card.Invitation-Offer.UNTIL-10/27/2026."
        self.assertEqual(
            SupabaseRepository.extract_reported_identifier("url", message),
            "https://bdoph.me/?Credit.Card.Invitation-Offer.UNTIL-10/27/2026",
        )
        self.assertEqual(
            SupabaseRepository.normalize_reported_identifier("url", message),
            "bdoph.me/?credit.card.invitation-offer.until-10/27/2026",
        )

    def test_url_pattern_uses_only_a_normalized_host_for_hashing(self):
        host = SupabaseRepository.url_pattern_host("https://www.example.com/download/app.apk?campaign=private")
        self.assertEqual(host, "www.example.com")
        self.assertNotEqual(SupabaseRepository.identifier_hash(host or ""), SupabaseRepository.identifier_hash("https://www.example.com/download/app.apk?campaign=private"))


if __name__ == "__main__":
    unittest.main()
