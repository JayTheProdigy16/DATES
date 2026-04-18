"""
Unit tests for the Campaign Tracker.
"""

import sys
import os
import importlib.util
from datetime import datetime, timezone, timedelta

# Direct import of campaign_tracker module
src_dir = os.path.join(os.path.dirname(__file__), '..', 'src')
spec = importlib.util.spec_from_file_location(
    "campaign_tracker",
    os.path.join(src_dir, "analytics", "campaign_tracker.py")
)
campaign_module = importlib.util.module_from_spec(spec)
sys.modules["campaign_tracker"] = campaign_module
spec.loader.exec_module(campaign_module)

import unittest
from campaign_tracker import (
    CampaignTracker,
    Campaign,
    CampaignStatus,
    CampaignAlert,
    IOCType,
)


class TestCampaign(unittest.TestCase):
    """Test cases for Campaign dataclass."""

    def test_campaign_creation(self):
        """Test creating a Campaign object."""
        campaign = Campaign(
            campaign_id="CAMP-20240101-0001",
            primary_ioc="192.168.1.100",
            ioc_type=IOCType.IP_ADDRESS,
        )

        self.assertEqual(campaign.campaign_id, "CAMP-20240101-0001")
        self.assertEqual(campaign.primary_ioc, "192.168.1.100")
        self.assertEqual(campaign.ioc_type, IOCType.IP_ADDRESS)
        self.assertEqual(campaign.status, CampaignStatus.ACTIVE)

    def test_campaign_with_tickets(self):
        """Test campaign with tickets."""
        campaign = Campaign(
            campaign_id="CAMP-20240101-0002",
            primary_ioc="malware.com",
            ioc_type=IOCType.DOMAIN,
            ticket_ids=["T1", "T2", "T3"],
            clients_affected={"Client A", "Client B"},
        )

        self.assertEqual(campaign.ticket_count, 3)
        self.assertEqual(len(campaign.clients_affected), 2)

    def test_campaign_to_dict(self):
        """Test converting Campaign to dictionary."""
        campaign = Campaign(
            campaign_id="CAMP-20240101-0003",
            primary_ioc="abc123hash",
            ioc_type=IOCType.FILE_HASH,
            ticket_ids=["T1", "T2"],
            severity="high",
        )

        result = campaign.to_dict()

        self.assertEqual(result["campaign_id"], "CAMP-20240101-0003")
        self.assertEqual(result["ioc_type"], "file_hash")
        self.assertEqual(result["ticket_count"], 2)
        self.assertEqual(result["severity"], "high")

    def test_campaign_from_dict(self):
        """Test creating Campaign from dictionary."""
        data = {
            "campaign_id": "CAMP-20240101-0004",
            "primary_ioc": "10.0.0.1",
            "ioc_type": "ip_address",
            "status": "monitoring",
            "ticket_ids": ["T1"],
            "all_iocs": ["10.0.0.1", "10.0.0.2"],
            "clients_affected": ["Client A"],
            "first_seen": "2024-01-01T00:00:00+00:00",
            "last_seen": "2024-01-01T01:00:00+00:00",
        }

        campaign = Campaign.from_dict(data)

        self.assertEqual(campaign.campaign_id, "CAMP-20240101-0004")
        self.assertEqual(campaign.status, CampaignStatus.MONITORING)
        self.assertIn("10.0.0.2", campaign.all_iocs)

    def test_campaign_duration(self):
        """Test campaign duration calculation."""
        now = datetime.now(timezone.utc)
        campaign = Campaign(
            campaign_id="CAMP-TEST",
            primary_ioc="test.com",
            ioc_type=IOCType.DOMAIN,
            first_seen=now - timedelta(hours=5),
            last_seen=now,
        )

        self.assertAlmostEqual(campaign.duration_hours, 5.0, places=1)


class TestIOCType(unittest.TestCase):
    """Test IOCType enum."""

    def test_all_types_exist(self):
        """Test all expected IOC types exist."""
        expected_types = [
            "ip_address",
            "domain",
            "file_hash",
            "email",
            "url",
        ]

        for expected in expected_types:
            self.assertTrue(
                any(t.value == expected for t in IOCType),
                f"IOCType.{expected} should exist"
            )


class TestCampaignStatus(unittest.TestCase):
    """Test CampaignStatus enum."""

    def test_all_statuses_exist(self):
        """Test all expected statuses exist."""
        expected_statuses = ["active", "monitoring", "resolved"]

        for expected in expected_statuses:
            self.assertTrue(
                any(s.value == expected for s in CampaignStatus),
                f"CampaignStatus.{expected} should exist"
            )


class TestCampaignTracker(unittest.TestCase):
    """Test cases for CampaignTracker."""

    def setUp(self):
        """Set up test fixtures."""
        self.tracker = CampaignTracker(min_tickets_for_campaign=3)

    def test_process_ticket_no_iocs(self):
        """Test processing ticket without IOCs."""
        alert = self.tracker.process_ticket(
            ticket_id="T1",
            iocs=[],
            severity="high",
        )

        # No IOCs means no campaign
        self.assertIsNone(alert)

    def test_process_ticket_single(self):
        """Test processing single ticket."""
        alert = self.tracker.process_ticket(
            ticket_id="T1",
            iocs=["192.168.1.1"],
            severity="high",
            client="Acme Corp",
        )

        # Single ticket shouldn't create campaign
        self.assertIsNone(alert)

    def test_ioc_classification_ip(self):
        """Test IOC classification for IP addresses."""
        ioc_type = self.tracker._classify_ioc("192.168.1.1")
        self.assertEqual(ioc_type, IOCType.IP_ADDRESS)

    def test_ioc_classification_domain(self):
        """Test IOC classification for domains."""
        ioc_type = self.tracker._classify_ioc("malware.example.com")
        self.assertEqual(ioc_type, IOCType.DOMAIN)

    def test_ioc_classification_hash_md5(self):
        """Test IOC classification for MD5 hashes."""
        ioc_type = self.tracker._classify_ioc("d41d8cd98f00b204e9800998ecf8427e")
        self.assertEqual(ioc_type, IOCType.FILE_HASH)

    def test_ioc_classification_hash_sha256(self):
        """Test IOC classification for SHA256 hashes."""
        sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        ioc_type = self.tracker._classify_ioc(sha256)
        self.assertEqual(ioc_type, IOCType.FILE_HASH)

    def test_ioc_classification_email(self):
        """Test IOC classification for emails."""
        ioc_type = self.tracker._classify_ioc("attacker@malware.com")
        self.assertEqual(ioc_type, IOCType.EMAIL)

    def test_ioc_classification_url(self):
        """Test IOC classification for URLs."""
        ioc_type = self.tracker._classify_ioc("https://malware.com/payload")
        self.assertEqual(ioc_type, IOCType.URL)

    def test_get_campaign_none(self):
        """Test getting non-existent campaign."""
        campaign = self.tracker.get_campaign("nonexistent")
        self.assertIsNone(campaign)

    def test_get_campaign_for_ticket_none(self):
        """Test getting campaign for ticket not in any campaign."""
        campaign = self.tracker.get_campaign_for_ticket("T999")
        self.assertIsNone(campaign)

    def test_get_active_campaigns_empty(self):
        """Test getting active campaigns when none exist."""
        campaigns = self.tracker.get_active_campaigns()
        self.assertEqual(len(campaigns), 0)

    def test_get_all_campaigns(self):
        """Test getting all campaigns."""
        campaigns = self.tracker.get_all_campaigns()
        self.assertIsInstance(campaigns, list)

    def test_resolve_campaign_not_found(self):
        """Test resolving non-existent campaign."""
        result = self.tracker.resolve_campaign("nonexistent")
        self.assertFalse(result)

    def test_get_pending_alerts_empty(self):
        """Test getting pending alerts when none exist."""
        alerts = self.tracker.get_pending_alerts()
        self.assertEqual(len(alerts), 0)

    def test_get_campaign_summary(self):
        """Test getting campaign summary."""
        summary = self.tracker.get_campaign_summary()

        self.assertIn("active_campaigns", summary)
        self.assertIn("total_campaigns", summary)
        self.assertIn("total_tickets_in_campaigns", summary)
        self.assertEqual(summary["active_campaigns"], 0)

    def test_check_ticket_for_campaign_no_match(self):
        """Test checking ticket for campaign with no match."""
        result = self.tracker.check_ticket_for_campaign(
            ticket_id="T1",
            iocs=["unknown.ioc.com"],
        )

        self.assertFalse(result["is_part_of_campaign"])

    def test_auto_resolve_inactive(self):
        """Test auto-resolving inactive campaigns."""
        # No campaigns to resolve
        resolved = self.tracker.auto_resolve_inactive()
        self.assertEqual(resolved, 0)

    def test_campaign_creation_with_threshold_met(self):
        """Test campaign is created when min_tickets threshold is met."""
        tracker = CampaignTracker(min_tickets_for_campaign=2)
        shared_ioc = "malicious-domain.com"

        # First ticket - no campaign yet
        alert1 = tracker.process_ticket(
            ticket_id="T1",
            iocs=[shared_ioc],
            severity="high",
            client="ClientA",
        )
        self.assertIsNone(alert1)

        # Second ticket with same IOC - should trigger campaign
        alert2 = tracker.process_ticket(
            ticket_id="T2",
            iocs=[shared_ioc],
            severity="critical",
            client="ClientB",
        )
        self.assertIsNotNone(alert2)
        self.assertIsInstance(alert2, CampaignAlert)

        # Verify campaign properties
        active = tracker.get_active_campaigns()
        self.assertEqual(len(active), 1)
        self.assertGreaterEqual(active[0].ticket_count, 2)
        self.assertGreaterEqual(len(active[0].clients_affected), 1)

    def test_campaign_id_generation(self):
        """Test campaign ID generation."""
        id1 = self.tracker._generate_campaign_id()
        id2 = self.tracker._generate_campaign_id()

        # IDs should be different
        self.assertNotEqual(id1, id2)

        # IDs should follow format
        self.assertTrue(id1.startswith("CAMP-"))
        self.assertTrue(id2.startswith("CAMP-"))


class TestCampaignAlert(unittest.TestCase):
    """Test CampaignAlert dataclass."""

    def test_alert_creation(self):
        """Test creating a CampaignAlert."""
        campaign = Campaign(
            campaign_id="CAMP-TEST",
            primary_ioc="test.com",
            ioc_type=IOCType.DOMAIN,
        )

        alert = CampaignAlert(
            campaign=campaign,
            alert_type="new_campaign",
            message="Test alert",
        )

        self.assertEqual(alert.alert_type, "new_campaign")
        self.assertEqual(alert.message, "Test alert")
        self.assertIsNotNone(alert.created_at)

    def test_alert_to_dict(self):
        """Test converting CampaignAlert to dictionary."""
        campaign = Campaign(
            campaign_id="CAMP-TEST",
            primary_ioc="10.0.0.1",
            ioc_type=IOCType.IP_ADDRESS,
        )

        alert = CampaignAlert(
            campaign=campaign,
            alert_type="campaign_update",
            message="Campaign escalating",
        )

        result = alert.to_dict()

        self.assertEqual(result["campaign_id"], "CAMP-TEST")
        self.assertEqual(result["alert_type"], "campaign_update")
        self.assertIn("campaign", result)


class TestCampaignTrackerWithMinThreshold(unittest.TestCase):
    """Test campaign creation with minimum threshold of 2."""

    def setUp(self):
        """Set up test fixtures with low threshold."""
        self.tracker = CampaignTracker(min_tickets_for_campaign=2)

    def test_duplicate_ticket_ignored(self):
        """Test that processing same ticket twice is ignored."""
        shared_ioc = "repeated.malware.com"

        # Process same ticket twice
        alert1 = self.tracker.process_ticket("T1", [shared_ioc], "high")
        alert2 = self.tracker.process_ticket("T1", [shared_ioc], "high")

        # Second should be ignored (already processed)
        self.assertIsNone(alert2)


if __name__ == "__main__":
    unittest.main()
