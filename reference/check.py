from PIL import Image
for i,rgb in enumerate([(22,137,79),(203,64,84)]):
    im=Image.open('receipts/frame%d.png'%i).convert('RGB')
    w,h=im.size
    crop=im.crop((w*3//10,h*3//10,w*7//10,h*7//10))
    if crop.getcolors()!=[(crop.width*crop.height,rgb)]:raise ValueError((i,crop.getcolors(3)))
    print('FRAME_OK',i,rgb,w,h)