"""Fail the Render build when an active model cannot be loaded."""

from pathlib import Path

from app.detection import Detector


def main():
    detector = Detector(Path(__file__).resolve().parents[1])
    if (detector.root / "models" / "url-threat-current.json").exists():
        detector.model("url-threat")
    detector.analyze("url", "https://example.org")
    detector.analyze("message", "See you at the meeting tomorrow.")
    if (detector.root / "models" / "url-page-current.json").exists():
        experimental = Detector(detector.root, page_model=True)
        result = experimental.analyze("url", "https://example.org", [0] * 8)
        if not result["page_evidence"]:
            raise RuntimeError("The packaged page model was not used.")


if __name__ == "__main__":
    main()
