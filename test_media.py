import unittest
import app as appmod


class MediaPlaybackTests(unittest.TestCase):
    def setUp(self):
        appmod.app.config["TESTING"] = True
        self.client = appmod.app.test_client()
        self.client.post("/login", data={"username": "admin", "password": "admin123"})

    def test_engine_clip_served_with_audio_type(self):
        for path in ["/static/audio/engines/car1.wav", "/static/audio/engines/bike80.wav"]:
            r = self.client.get(path)
            self.assertEqual(r.status_code, 200)
            self.assertIn("audio", r.headers.get("Content-Type", ""))

    def test_engine_button_has_clip_and_handler(self):
        car = self.client.get("/car/1").get_data(as_text=True)
        bike = self.client.get("/bike/1").get_data(as_text=True)
        self.assertIn('data-engine="/static/audio/engines/car1.wav"', car)
        self.assertIn("playEngineSound(this)", car)
        self.assertIn('data-engine="/static/images/bike1_1.jpg"'.replace("images/bike1_1.jpg", "audio/engines/bike1.wav"), bike)

    def test_youtube_command_helper_present(self):
        home = self.client.get("/").get_data(as_text=True)
        self.assertIn("youtubeCommand", home)
        self.assertIn("unMute", home)

    def test_engine_sound_uses_load_before_play(self):
        home = self.client.get("/").get_data(as_text=True)
        self.assertIn("a.load();", home)


if __name__ == "__main__":
    unittest.main()