import unittest
import os
import app as appmod


class EngineAudioTests(unittest.TestCase):
    def setUp(self):
        appmod.app.config["TESTING"] = True
        self.client = appmod.app.test_client()

    def test_all_models_have_clips(self):
        missing = []
        for c in appmod.CARS:
            p = f"static/audio/engines/car{c['id']}.wav"
            if not os.path.exists(p):
                missing.append(p)
        for b in appmod.BIKES:
            p = f"static/audio/engines/bike{b['id']}.wav"
            if not os.path.exists(p):
                missing.append(p)
        self.assertEqual(missing, [])

    def test_clips_are_unique(self):
        import hashlib

        seen = {}
        for name in os.listdir("static/audio/engines"):
            h = hashlib.md5(open(f"static/audio/engines/{name}", "rb").read()).hexdigest()
            self.assertNotIn(h, seen, f"{name} duplicates {seen.get(h)}")
            seen[h] = name

    def test_clip_is_served(self):
        r = self.client.get("/static/audio/engines/car1.wav")
        self.assertEqual(r.status_code, 200)

    def test_detail_page_links_engine_clip(self):
        self.client.post("/login", data={"username": "admin", "password": "admin123"})
        body = self.client.get("/car/1").get_data(as_text=True)
        self.assertIn('data-engine="/static/audio/engines/car1.wav"', body)
        bike = self.client.get("/bike/1").get_data(as_text=True)
        self.assertIn('data-engine="/static/audio/engines/bike1.wav"', bike)


if __name__ == "__main__":
    unittest.main()