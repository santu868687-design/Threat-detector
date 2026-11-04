"""Fail the Render build when an active model cannot be loaded."""

from pathlib import Path

from app.detection import Detector


def main():
    detector = Detector(Path(__file__).resolve().parents[1])
    detector.analyze("url", "https://example.org")
    detector.analyze("message", "See you at the meeting tomorrow.")


if __name__ == "__main__":
    main()
