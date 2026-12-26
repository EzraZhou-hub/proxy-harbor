# Proxy Harbor 视觉资源

本次使用内置 image_gen 生成图标和场景。人物图标保留旧图中的橙发、金花和盾牌，改为抬头直视的近景。侧栏原来的单色盾牌和网页图标均由新的人物图标替代。连接概览的昼夜插画只代表外观，真实保护状态以会话标签和说明为准。

## 项目资源

以下路径相对于 app/proxy-harbor。

| 用途 | 文件 |
| --- | --- |
| 人物原图 | `build/appicon.png` |
| Windows 桌面、安装与卸载、快捷方式 | `build/windows/icon.ico` |
| Windows 通知区域 | `build/tray.ico` |
| 应用内标识与网页标签 | `frontend/public/harbor.png` |
| 概览插画 | `frontend/src/harbor-day.jpg` 和 `frontend/src/harbor-night.jpg` |
| macOS 应用与磁盘映像 | `build/darwin/icons.icns`、`build/darwin/dmg-file-icon.icns`、`build/darwin/dmg-file-icon.png`、`build/appicon.icon/Assets/harbor.png` |
| 移动平台模板 | `build/ios/icon.png` 和 `build/android/app/src/main/res/mipmap-*/ic_launcher{,_round}.png` |

`build/Taskfile.yml` 的 `generate:icons` 从人物原图生成两种 ICO 和两种 ICNS。模板自带的旧 Assets.car 已移除，由 macOS 上的 Icon Composer 工具链生成新资源。网页、Icon Composer 和移动端 PNG 为单独导出的尺寸，更换原图时需同步更新。

## 生成提示词

### 人物重绘

输入为改版前的 build/appicon.png。

```text
Use case: logo-brand. Redraw the attached Proxy Harbor app icon as a single premium desktop app icon, square 1:1 PNG with actual transparent corners. Image 1 is the current icon, keep the identity of this original adult woman guardian with long glowing copper-orange hair, a golden sun-flower hairpin on her left (viewer's right), and a white and gold shield. Give her a new poised, lively alert expression, a small confident friendly smile and bright wide-open sea-teal eyes with direct eye contact. Upright head, slight three-quarter turn, a few windswept sculptural locks. No hands, no resting face, no swords or weapons. Art direction: stunning modern Japanese anime game key-art, crisp confident cel-shading, delicate expressive face with carefully painted irises, thick graphic masses, fresh vivid light. Dramatically simplify and ZOOM IN for clarity at 32px. Large centered face dominates upper two thirds, eyes just above center, hair sweeps to edges. One single bold ivory shield crest with broad champagne-gold rim and teal inset four-point compass star rises in front at bottom center, cropped by lower edge, only hints of a midnight naval cape and ivory collar. Rich deep ocean teal backdrop with a luminous turquoise rim light from behind separating the copper hair, one sweeping broken gold orbit, minimal glints. Strong warm/cool contrast. Smooth continuous rounded-square silhouette fills nearly the entire square canvas, slim clean edge, outside the rounded square is fully transparent. No background beyond icon, no mockup, no text, no letters, no watermark, no heavy frame or external glow, no visual clutter or intricate filigree.
```

### 人物最终配色

输入为上一步的重绘结果。

```text
Use case: precise-object-edit. Image 1 is the finished Proxy Harbor app icon. A pure palette adjustment to coordinate with the new maritime blue UI. Replace all teal-green hues (background, rim light, irises, compass-star inlay only) with vibrant clear ocean BLUE hues, from deep midnight navy through sapphire blue to bright sky-blue highlights. No green or turquoise. Keep the copper-orange hair, ivory shield, gold trim, face, expression, proportions, pose, illustration style, and all other details exactly as in the original. Same full-frame square icon with clean rounded corners. True alpha transparency outside the icon. No additional padding, no outside shadow or glow, no lettering.
```

### 日间插画

```text
Use case: illustration-story. Production art asset for Proxy Harbor, an elegant desktop utility. Paint a wide landscape 2.5:1 panoramic illustration of a tranquil Japanese seaside lighthouse at morning, framed for a short horizontal header. A beautiful minimal yet evocative hand-painted anime background with clean layered shapes, luminous airy color and subtle gouache texture. A single elegant, charming white tapered lighthouse with a warm vermilion copper roof, glass lantern, navy balcony and a matching little white keeper's cottage stand atop a beautiful rocky pine-covered island on the right. Layered blue-teal headlands, a few windswept pines, sunlit turquoise sea, white foam highlights, soft cream cumulus clouds drifting across a very pale powder cyan sky. A few small gulls in flight, a tiny ivory sailboat mid-distance. Slightly elevated view. Critical composition: position the lighthouse center at 76% across the entire image, roof at 15% from top, shoreline at 80% from top, ocean horizon about 65%, clouds and silhouettes continuing to right edge. Absolutely all the significant subject matter is RIGHT aligned. The left third fades out to near-white airy mist and pale blue sky and sea with almost no detail. Soft atmospheric perspective, restrained palette of desaturated blue-green and luminous ivory, tiny coral accents only on the roof. Feel peaceful, breezy, polished, sophisticated and light. Edge-to-edge art only, absolutely no UI, NO writing, typography, insignia, logos, people, text, borders or framing, no sun disk.
```

### 夜间插画

输入为日间插画。

```text
Use case: lighting-weather. Edit Image 1, the daytime lighthouse illustration, to create the NIGHT MODE equivalent for the very same desktop UI. Match the very wide 2.5:1 canvas and precisely keep the composition, positions and sizes, the same sailboat, pine island, cottages, rocks and white lighthouse. Only change time of day to peaceful moonlit night, rich inky navy sky with a handful of delicate stars, elegant moonlight on clouds and a few bright silver glints on the sea, warm golden light from the windows and a softly glowing amber beacon at the top of the lighthouse. Dark midnight BLUE palette. The left third melts into deep dark muted blue (#182539) haze, little to no detail there so type can be overlaid later. No text, no interface, no frame, no moon disc, no additional objects. Full bleed.
```
