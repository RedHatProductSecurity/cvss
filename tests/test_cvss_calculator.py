import contextlib
import io
import subprocess
import sys
import unittest
from os import path
from unittest.mock import patch

ROOT_DIR = path.dirname(path.dirname(path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)

from cvss import CVSS2, CVSS3, CVSS4, CVSSError
from cvss.cvss_calculator import main


class TestCVSSCalculator(unittest.TestCase):
    def _run_main(self, argv):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with patch.object(sys, "argv", argv):
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                main()
        return stdout.getvalue(), stderr.getvalue()

    def _expected_error_message(self, cls, vector):
        with self.assertRaises(CVSSError) as ctx:
            cls(vector)
        return str(ctx.exception)

    def test_invalid_vector_writes_to_stderr(self):
        """
        CVSSError diagnostics are written to stderr and leave stdout empty across versions.
        """
        cases = [
            (None, CVSS3),
            ("-2", CVSS2),
            ("-3", CVSS3),
            ("-4", CVSS4),
        ]
        for flag, cls in cases:
            expected_msg = self._expected_error_message(cls, "bad")
            for json_args in ([], ["--json"]):
                argv = ["cvss_calculator"]
                if flag is not None:
                    argv.append(flag)
                argv.extend(json_args)
                argv.extend(["-v", "bad"])
                stdout, stderr = self._run_main(argv)
                self.assertEqual("", stdout, "Expected empty stdout for argv={0}".format(argv))
                self.assertEqual(
                    expected_msg,
                    stderr.strip(),
                    "Expected CVSSError on stderr for argv={0}".format(argv),
                )

    def test_valid_vectors_write_to_stdout(self):
        """
        Valid vectors print output to stdout and leave stderr empty.
        """
        v31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        stdout, stderr = self._run_main(["cvss_calculator", "-v", v31])
        self.assertEqual("", stderr)
        self.assertIn("CVSS3", stdout)
        self.assertIn("Base Score:", stdout)

        stdout_json, stderr_json = self._run_main(["cvss_calculator", "--json", "-v", v31])
        self.assertEqual("", stderr_json)
        self.assertIn("CVSS3", stdout_json)
        self.assertIn("CVSS vector in JSON:", stdout_json)

        v40 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
        stdout_v4, stderr_v4 = self._run_main(["cvss_calculator", "-4", "--json", "-v", v40])
        self.assertEqual("", stderr_v4)
        self.assertIn("CVSS4", stdout_v4)
        self.assertIn("CVSS vector in JSON:", stdout_v4)

    def test_cli_subprocess_invalid_vector_json_mode(self):
        """
        Running the CLI as a subprocess sends invalid-vector errors to stderr, not stdout.
        """
        expected_msg = self._expected_error_message(CVSS3, "bad")
        result = subprocess.run(
            [sys.executable, "-m", "cvss.cvss_calculator", "--json", "--vector", "bad"],
            cwd=ROOT_DIR,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        self.assertEqual(0, result.returncode)
        self.assertEqual("", result.stdout)
        self.assertEqual(expected_msg, result.stderr.strip())


if __name__ == "__main__":
    unittest.main()
