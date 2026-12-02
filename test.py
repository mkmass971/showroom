import unittest
import app as appmod


class AutoLabTests(unittest.TestCase):
    def setUp(self):
        appmod.app.config["TESTING"] = True
        self.client = appmod.app.test_client()

    def login(self, username="admin", password="password123"):
        return self.client.post(
            "/login", data={"username": username, "password": password}
        )

    def test_home_loads(self):
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)

    def test_cars_list_loads(self):
        res = self.client.get("/cars")
        self.assertEqual(res.status_code, 200)

    def test_bikes_list_loads(self):
        res = self.client.get("/bikes")
        self.assertEqual(res.status_code, 200)

    def test_car_detail_loads(self):
        res = self.client.get("/car/1")
        self.assertEqual(res.status_code, 200)

    def test_car_detail_not_found(self):
        res = self.client.get("/car/9999")
        self.assertEqual(res.status_code, 302)

    def test_login_page_loads(self):
        res = self.client.get("/login")
        self.assertEqual(res.status_code, 200)

    def test_register_page_loads(self):
        res = self.client.get("/register")
        self.assertEqual(res.status_code, 200)

    def test_logout_redirects(self):
        self.login()
        res = self.client.get("/logout")
        self.assertEqual(res.status_code, 302)

    def test_register_and_login_flow(self):
        import time

        uname = f"tester_{int(time.time())}"
        email = f"{uname}@example.com"
        r = self.client.post(
            "/register",
            data={
                "full_name": "Test R",
                "username": uname,
                "email": email,
                "password": "secret123",
                "confirm": "secret123",
            },
        )
        self.assertEqual(r.status_code, 302)

        self.client.get("/logout")
        r = self.client.post(
            "/login", data={"username": uname, "password": "secret123"}
        )
        self.assertEqual(r.status_code, 302)

        r = self.client.get("/account")
        self.assertEqual(r.status_code, 200)

    def test_google_demo_signin(self):
        r = self.client.get("/auth/google?email=googler@example.com")
        self.assertEqual(r.status_code, 302)
        r = self.client.get("/account")
        self.assertEqual(r.status_code, 200)

    def test_buy_records_activity(self):
        self.login()
        r = self.client.get("/buy/car/1")
        self.assertEqual(r.status_code, 302)
        r = self.client.get("/account")
        body = r.get_data(as_text=True)
        self.assertIn("Tesla Model S Plaid", body)

    def test_view_records_activity(self):
        self.login()
        self.client.get("/car/2")
        r = self.client.get("/account")
        self.assertIn("Porsche 911 GT3 RS", r.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()