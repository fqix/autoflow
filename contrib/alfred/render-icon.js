// Renders an SVG file to a square PNG with AppKit (NSImage reads SVG), so that the build needs
// no extra tools: osascript -l JavaScript render-icon.js <in.svg> <out.png> <pixels>
ObjC.import("AppKit");
function run(argv) {
  const src = argv[0], dst = argv[1], n = Number(argv[2]);
  const img = $.NSImage.alloc.initWithContentsOfFile(src);
  if (img.isNil()) throw new Error("cannot read " + src);
  const rep = $.NSBitmapImageRep.alloc.initWithBitmapDataPlanesPixelsWidePixelsHighBitsPerSampleSamplesPerPixelHasAlphaIsPlanarColorSpaceNameBytesPerRowBitsPerPixel(null, n, n, 8, 4, true, false, $.NSDeviceRGBColorSpace, 0, 0);
  $.NSGraphicsContext.saveGraphicsState;
  $.NSGraphicsContext.setCurrentContext($.NSGraphicsContext.graphicsContextWithBitmapImageRep(rep));
  img.drawInRectFromRectOperationFraction($.NSMakeRect(0, 0, n, n), $.NSZeroRect, $.NSCompositingOperationSourceOver, 1);
  $.NSGraphicsContext.restoreGraphicsState;
  if (!rep.representationUsingTypeProperties($.NSBitmapImageFileTypePNG, $()).writeToFileAtomically(dst, true)) throw new Error("cannot write " + dst);
  return "";
}
