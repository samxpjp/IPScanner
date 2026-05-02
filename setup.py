# setup.py
import sys
from cx_Freeze import setup, Executable

# 如果你想給你的程式加上圖示，請將 icon 檔案放在與 setup.py 同一個資料夾
# 並修改 icon="app_icon.ico"
# base="Win32GUI" 用於隱藏命令提示字元視窗
base = "Win32GUI" if sys.platform == "win32" else None

# 定義要打包的執行檔
executables = [
    Executable(
        "main.py",
        base=base,
        icon="app_icon.ico",  # 設定你的圖示檔案
    )
]

# 定義額外的打包選項
options = {
    'build_exe': {
        'includes': ['tkinter', 'ttkbootstrap', 'ipaddress', 'concurrent.futures', 'threading', 'platform', 'subprocess'], # 額外包含的模組，如果 cx_Freeze 無法自動偵測
        'excludes': ['unittest', 'test', 'distutils'], # 排除不需要的模組
        'include_files': [
            'app_icon.ico', # 確保圖示檔案被打包
            'scanner.py',
            'gui.py', # 或是 gui.py
            'ping_utils.py',
            'hostname_lookup.py',
            'mac_lookup.py',
            'port_scan.py',
            # 如果你有其他額外檔案，例如圖片、數據庫等，也要加在這裡
        ]
    }
}

setup(
    name="IPScanner",
    version="1.0",
    description="An IP scanning tool",
    options=options,
    executables=executables
)