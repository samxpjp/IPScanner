# main_qt.py
from gui_qt import IPScannerGUIQt
from PyQt5.QtWidgets import QApplication
import sys

def main():
    app = QApplication(sys.argv)
    win = IPScannerGUIQt()
    win.show()
    sys.exit(app.exec_())

if __name__ == "__main__":
    main()
