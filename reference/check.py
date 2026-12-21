from PIL import Image
im=Image.open('receipts/frame.png').convert('RGB')
for x in [0.35,0.5,0.65]:
    for y in [0.35,0.5,0.65]:
        rgb=im.getpixel((int(im.width*x),int(im.height*y)))
        if rgb!=(22,137,79):raise SystemExit(str(rgb))
print('PIXELS_OK',im.size)
