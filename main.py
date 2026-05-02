# main.py
from PyQt5.QtWidgets import QApplication
import sys
from gui_qt import IPScannerGUIQt
def main():
    app = QApplication(sys.argv)
    win = IPScannerGUIQt()
    win.show()
    sys.exit(app.exec_())

if __name__ == "__main__":
    main()
