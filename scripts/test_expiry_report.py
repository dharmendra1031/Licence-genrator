import datetime as dt
import unittest
from expiry_report import render

NOW = dt.datetime(2026, 12, 12, tzinfo=dt.timezone.utc)

def row(i, days, status="Active", product=1):
    return dict(customerId=i, customer=f"Demo Customer {i}", productId=product,
                productCode={1:"BusinessLite-DEMO",2:"SecondProduct-DEMO"}[product],
                licenseId=str(9007199254740992+i), revision=1,
                expiresAtUtc=(NOW+dt.timedelta(days=days)).isoformat(), status=status)

class ReminderTests(unittest.TestCase):
    def test_boundaries_and_stale_status(self):
        report, count = render([row(i+1, d) for i,d in enumerate([-1,0,1,7,15,30,31])] + [row(8,-5,"Revoked"), row(9,7,product=2)], NOW)
        self.assertEqual(count,7)
        for label in ("Expired","Within 1 day","Within 7 days","Within 15 days","Within 30 days","SecondProduct-DEMO"):
            self.assertIn(label, report)
        self.assertNotIn("| 7 |", report)
        self.assertNotIn("| 8 |", report)
        self.assertIn("9007199254740993",report)

    def test_renewal_and_empty(self):
        self.assertEqual(render([row(1,365,"Due soon")], NOW)[1],0)
        self.assertEqual(render([],NOW)[1],0)

    def test_invalid_and_duplicate(self):
        item = row(1,7)
        with self.assertRaises(ValueError): render([item,item],NOW)
        for changes in ({"productCode":"BusinessLite"},{"customer":"Real person"},{"licenseId":123},{"status":"Other"},{"expiresAtUtc":"2026-12-12T00:00:00"}):
            with self.assertRaises(ValueError): render([dict(item,**changes)],NOW)

if __name__ == "__main__":
    unittest.main()
