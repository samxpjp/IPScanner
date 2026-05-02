from PIL import Image, ImageDraw
import math

def create_radar_icon(path='app_icon.png', size=256):
    img = Image.new('RGBA', (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    # 背景圓
    draw.ellipse([(0, 0), (size-1, size-1)], fill='#1e88e5', outline='#1565c0', width=4)
    # 雷達掃描線
    for angle in [30, 60, 120, 150, 210, 240, 300, 330]:
        x2 = size//2 + int((size//2-16)*0.95 * math.cos(math.radians(angle)))
        y2 = size//2 + int((size//2-16)*0.95 * math.sin(math.radians(angle)))
        draw.line([(size//2, size//2), (x2, y2)], fill='#90caf9', width=4)
    # 幾個圓環
    for r in [size//4, size//3, size//2-16]:
        draw.ellipse([(size//2-r, size//2-r), (size//2+r, size//2+r)], outline='#90caf9', width=2)
    # 中心亮點
    draw.ellipse([(size//2-10, size//2-10), (size//2+10, size//2+10)], fill='#fffde7', outline='#fffde7')
    img.save(path)

if __name__ == '__main__':
    create_radar_icon()
