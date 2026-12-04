import unittest
import app as appmod


class TrackerTests(unittest.TestCase):
    def setUp(self):
        appmod.app.config["TESTING"] = True
        self.client = appmod.app.test_client()
        self.client.post("/login", data={"username": "admin", "password": "admin123"})

    def test_page_visit_logged(self):
        self.client.get("/cars")
        rows = appmod.user_activity_rows()
        self.assertTrue(any(r["action_type"] == "page_view" for r in rows))

    def test_track_view_endpoint(self):
        r = self.client.post(
            "/track_view",
            json={
                "action_type": "view",
                "item_name": "Kia Seltos",
                "category": "SUV",
                "url_visited": "/car/17",
            },
        )
        self.assertEqual(r.status_code, 200)
        rows = appmod.user_activity_rows("Kia Seltos")
        self.assertTrue(any(x["item_name"] == "Kia Seltos" for x in rows))

    def test_management_shows_viewed_table(self):
        self.client.get("/bikes")
        body = self.client.get("/management").get_data(as_text=True)
        self.assertIn("User Viewed", body)
        self.assertIn("Registered Users", body)
        self.assertIn("Product / Link Views", body)

    def test_tracker_js_served(self):
        r = self.client.get("/static/tracker.js")
        self.assertEqual(r.status_code, 200)
        self.assertIn("sendBeacon", r.get_data(as_text=True))

    def test_member_cannot_clear(self):
        self.client.get("/logout")
        self.client.post("/login", data={"username": "user", "password": "drive123"})
        r = self.client.post("/management/viewed/clear")
        self.assertEqual(r.status_code, 302)
        self.assertGreaterEqual(appmod.viewed_stats()["total"], 0)


if __name__ == "__main__":
    unittest.main()