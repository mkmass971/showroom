import time
import unittest
import app as appmod


class AuthTests(unittest.TestCase):
    def setUp(self):
        appmod.app.config["TESTING"] = True
        self.client = appmod.app.test_client()

    def login(self, u="admin", p="admin123"):
        return self.client.post("/login", data={"username": u, "password": p})

    def test_showroom_requires_login(self):
        self.assertEqual(self.client.get("/").status_code, 302)
        self.assertEqual(self.client.get("/cars").status_code, 302)
        self.assertEqual(self.client.get("/bikes").status_code, 302)

    def test_login_page_public(self):
        self.assertEqual(self.client.get("/login").status_code, 200)
        self.assertEqual(self.client.get("/register").status_code, 200)

    def test_admin_login_redirects_to_management(self):
        r = self.login()
        self.assertEqual(r.status_code, 302)
        self.assertIn("/management", r.headers["Location"])

    def test_member_login_redirects_to_showroom(self):
        r = self.login("user", "drive123")
        self.assertEqual(r.status_code, 302)
        self.assertIn("/", r.headers["Location"])
        self.assertEqual(self.client.get("/").status_code, 200)

    def test_failed_attempt_logged(self):
        self.client.post("/login", data={"username": "ghost_user", "password": "bad"})
        logs = appmod.login_logs("ghost_user")
        self.assertTrue(any(l["status"] == "Failed" for l in logs))

    def test_success_logged_with_ip_and_agent(self):
        self.login()
        logs = appmod.login_logs("admin")
        ok = [l for l in logs if l["status"] == "Success"]
        self.assertTrue(ok)
        self.assertTrue(ok[0]["ip_address"])
        self.assertTrue(ok[0]["user_agent"])

    def test_management_admin_only_clear(self):
        self.login("user", "drive123")
        r = self.client.post("/management/clear")
        self.assertEqual(r.status_code, 302)
        self.assertEqual(appmod.login_stats()["total"] > 0, True)

    def test_admin_can_view_management(self):
        self.login()
        body = self.client.get("/management").get_data(as_text=True)
        self.assertIn("Login History", body)
        self.assertIn("Registered Users", body)

    def test_register_creates_member(self):
        uname = f"member_{int(time.time())}"
        self.client.post(
            "/register",
            data={
                "full_name": "New Member",
                "username": uname,
                "email": f"{uname}@example.com",
                "password": "secret123",
                "confirm": "secret123",
            },
        )
        row = appmod.find_user_by_login(uname)
        self.assertIsNotNone(row)
        self.assertEqual(row["role"], "Member")


if __name__ == "__main__":
    unittest.main()