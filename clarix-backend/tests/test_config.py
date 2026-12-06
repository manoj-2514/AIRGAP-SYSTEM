import os
import tempfile
import unittest
from pathlib import Path

from clarix.config import ConfigError, Settings, load_dotenv


class DotEnv(unittest.TestCase):
    def write(self, text):
        d = Path(tempfile.mkdtemp()); p = d / ".env"; p.write_text(text, encoding="utf-8"); return p

    def test_parses_quotes_comments_export_and_bom(self):
        p = self.write('\ufeff# comment\n\nCLARIX_PORT=8123\nexport CLARIX_DEFAULT_MODEL="qwen3:4b"\nCLARIX_EMBED_MODEL=nomic-embed-text # trailing\nBROKEN LINE\nCLARIX_HOST=\'127.0.0.1\'\n')
        env = {}
        keys = load_dotenv(p, env)
        self.assertEqual(env, {"CLARIX_PORT": "8123", "CLARIX_DEFAULT_MODEL": "qwen3:4b", "CLARIX_EMBED_MODEL": "nomic-embed-text", "CLARIX_HOST": "127.0.0.1"})
        self.assertEqual(len(keys), 4)

    def test_real_environment_wins_and_missing_file_is_fine(self):
        env = {"CLARIX_PORT": "9000"}
        load_dotenv(self.write("CLARIX_PORT=1\nCLARIX_X=2\n"), env)
        self.assertEqual(env, {"CLARIX_PORT": "9000", "CLARIX_X": "2"})
        self.assertEqual(load_dotenv(Path("/nonexistent/.env"), {}), [])

    def test_tokens_are_loaded_with_explicit_roles(self):
        env = {
            "CLARIX_ADMIN_TOKENS": "Ada:" + "a" * 24,
            "CLARIX_OPERATOR_TOKENS": "Omar:" + "o" * 24,
            "CLARIX_VIEWER_TOKENS": "Vera:" + "v" * 24,
        }
        settings = Settings.from_env(env)
        self.assertEqual(settings.api_tokens, {"a" * 24: "Ada", "o" * 24: "Omar", "v" * 24: "Vera"})
        self.assertEqual(settings.api_roles, {"a" * 24: "admin", "o" * 24: "operator", "v" * 24: "viewer"})

    def test_rag_and_ollama_runtime_defaults_and_overrides(self):
        defaults = Settings.from_env({})
        self.assertEqual((defaults.rag_relative_cut, defaults.rag_min_score_neural, defaults.rag_min_score_lexical), (0.8, 0.5, 0.1))
        self.assertEqual((defaults.chat_timeout_s, defaults.num_ctx, defaults.keep_alive), (240.0, 4096, "30m"))
        self.assertEqual((defaults.chat_num_predict, defaults.rag_num_predict, defaults.rag_debug), (400, 350, False))
        configured = Settings.from_env({"CLARIX_RAG_RELATIVE_CUT": "0.7", "CLARIX_RAG_MIN_SCORE_NEURAL": "0.6",
                                        "CLARIX_CHAT_TIMEOUT_S": "180", "CLARIX_NUM_CTX": "8192",
                                        "CLARIX_KEEP_ALIVE": "45m", "CLARIX_CHAT_NUM_PREDICT": "300",
                                        "CLARIX_RAG_NUM_PREDICT": "250", "CLARIX_RAG_DEBUG": "1"})
        self.assertEqual((configured.rag_relative_cut, configured.rag_min_score_neural), (0.7, 0.6))
        self.assertEqual((configured.chat_timeout_s, configured.num_ctx, configured.keep_alive), (180.0, 8192, "45m"))
        self.assertEqual((configured.chat_num_predict, configured.rag_num_predict, configured.rag_debug), (300, 250, True))

    def test_legacy_single_token_remains_an_operator(self):
        settings = Settings.from_env({"CLARIX_API_TOKEN": "t" * 24})
        self.assertEqual(settings.api_tokens, {"t" * 24: "operator"})
        self.assertEqual(settings.api_roles, {"t" * 24: "operator"})

    def test_duplicate_or_short_role_tokens_are_rejected(self):
        with self.assertRaises(ConfigError):
            Settings.from_env({"CLARIX_ADMIN_TOKENS": "Ada:" + "a" * 24, "CLARIX_VIEWER_TOKENS": "Vera:" + "a" * 24})
        with self.assertRaises(ConfigError):
            Settings.from_env({"CLARIX_VIEWER_TOKENS": "Vera:short"})
        with self.assertRaises(ConfigError):
            Settings.from_env({"CLARIX_FAILED_LOGIN_LIMIT_PER_MIN": "0"})

    def test_from_env_reads_dotenv_in_cwd_and_still_validates(self):
        d = Path(tempfile.mkdtemp()); (d / ".env").write_text("CLARIX_DEFAULT_MODEL=qwen3:4b\nCLARIX_PORT=8111\n")
        old = os.getcwd(); saved = {k: os.environ.pop(k) for k in ("CLARIX_DEFAULT_MODEL", "CLARIX_PORT") if k in os.environ}
        try:
            os.chdir(d)
            s = Settings.from_env()
            self.assertEqual((s.default_model, s.port), ("qwen3:4b", 8111))
            (d / ".env").write_text("CLARIX_HOST=0.0.0.0\n"); os.environ.pop("CLARIX_HOST", None)
            with self.assertRaises(ConfigError):
                Settings.from_env()
        finally:
            os.chdir(old)
            for k in ("CLARIX_DEFAULT_MODEL", "CLARIX_PORT", "CLARIX_HOST"):
                os.environ.pop(k, None)
            os.environ.update(saved)


if __name__ == "__main__":
    unittest.main()
