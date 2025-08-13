from .gui import main as gui_main
from .tests_cli import main as tests_main


def main() -> None:
	gui_main()


def run_tests_cli() -> None:
	tests_main()


if __name__ == "__main__":
	gui_main()
