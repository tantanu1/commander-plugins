# libVLC files bundled with the videopreview plugin, and their licenses

libVLC **3.0.24**, from the official VideoLAN Windows zips (pinned SHA-256 in
`packaging/plugins-repo/fetch-libvlc.sh`):

| Target | Zip | SHA-256 |
|---|---|---|
| x86_64-pc-windows-msvc | https://download.videolan.org/pub/videolan/vlc/3.0.24/win64/vlc-3.0.24-win64.zip | `fcf30850371ad10c9373cc4f0f4501e7dee49e3e9ae9f20c72fb2661a1ca6323` |
| aarch64-pc-windows-msvc | https://download.videolan.org/pub/videolan/vlc/3.0.24/winarm64/vlc-3.0.24-winarm64.zip | `f096226211f67f8e06e50cd0d6a948d842db128ff22a676dc1ca1cc6114baba5` |
| source | https://download.videolan.org/pub/videolan/vlc/3.0.24/vlc-3.0.24.tar.xz | `e7cab503d1d7d5849b89d2cf0e1ee60d0ef6d012407791b644b9cfc0cc225fdf` |

Hashes are from the `.sha256` files VideoLAN publishes next to each zip. The file list is
`plugins/videopreview/libvlc-files.txt`. On arm64, an x86-only module (`*_sse2`) that is missing from
the zip is skipped.

Licenses were read from the source file headers at tag `3.0.24`
(github.com/videolan/vlc, mirror of code.videolan.org) for every source file Makefile.am lists
for each module. "LGPL" here means "GNU Lesser General Public License, version 2.1 or any
later version". **No bundled file is GPL.** Excluded on purpose (GPL code or GPL
libraries): x264 / x265 encoders, faad, a52 (liba52), dca, postproc, mad and every other module
not listed.

## Core

| File | Sources | License |
|---|---|---|
| libvlc.dll | lib/*.c (lib/core.c checked) | LGPL |
| libvlccore.dll | src/*.c (src/libvlc.c checked) | LGPL |

## Modules (`libvlc/plugins/...`)

| Module | DLL | Sources checked | License | Libraries linked (license) |
|---|---|---|---|---|
| filesystem | access/libfilesystem_plugin.dll | access/file.c, directory.c, fs.c | LGPL | - |
| mp4 | demux/libmp4_plugin.dll | demux/mp4/{mp4,libmp4,fragments,essetup,meta}.c, demux/asf/asfpacket.c | LGPL | zlib (zlib) |
| mkv | demux/libmkv_plugin.dll | demux/mkv/*.cpp (11 files), demux/mp4/libmp4.c, packetizer/dts_header.c | LGPL | libebml, libmatroska (LGPL-2.1) |
| avi | demux/libavi_plugin.dll | demux/avi/avi.c, libavi.c | LGPL | - |
| ts | demux/libts_plugin.dll | demux/mpeg/ts*.c and helpers, mux/mpeg/{csa,tables,tsutil}.c, codec/atsc_a65.c, codec/opus_header.c | LGPL; opus_header.c BSD-2-Clause (Xiph) | libdvbpsi (LGPL-2.1) |
| es | demux/libes_plugin.dll | demux/mpeg/es.c, packetizer/dts_header.c | LGPL | - |
| ps | demux/libps_plugin.dll | demux/mpeg/ps.c | LGPL | - |
| ogg | demux/libogg_plugin.dll | demux/ogg.c, oggseek.c, xiph_metadata.c | LGPL | libogg, libvorbis (BSD-3-Clause) |
| wav | demux/libwav_plugin.dll | demux/wav.c | LGPL | - |
| flacsys | demux/libflacsys_plugin.dll | demux/flac.c, xiph_metadata.c | LGPL | - |
| asf | demux/libasf_plugin.dll | demux/asf/{asf,libasf,asfpacket}.c | LGPL | - |
| mpgv | demux/libmpgv_plugin.dll | demux/mpeg/mpgv.c | LGPL | - |
| h26x | demux/libh26x_plugin.dll | demux/mpeg/h26x.c, packetizer/h264_nal.c | LGPL | - |
| avcodec | codec/libavcodec_plugin.dll | codec/avcodec/{avcodec,video,audio,subtitle,va,fourcc,chroma,encoder}.c, packetizer/av1_obu.c | LGPL | FFmpeg 8.1.2 libavcodec/libavutil (LGPL: see below), libgsm (permissive), openjpeg (BSD-2-Clause) |
| d3d11va | codec/libd3d11va_plugin.dll | codec/avcodec/{d3d11va,directx_va,va_surface,dxva_blacklist}.c, packetizer/{h264,hevc}_nal.c, video_chroma/{d3d11_fmt,dxgi_fmt}.c | LGPL | system |
| dxva2 | codec/libdxva2_plugin.dll | codec/avcodec/{dxva2,directx_va,va_surface,dxva_blacklist}.c, video_chroma/{d3d9_fmt,copy}.c | LGPL | system |
| flac | codec/libflac_plugin.dll | codec/flac.c | LGPL | libFLAC (BSD-3-Clause) |
| opus | codec/libopus_plugin.dll | codec/opus.c, opus_header.c | LGPL; opus_header.c BSD-2-Clause | libopus (BSD-3-Clause) |
| vorbis | codec/libvorbis_plugin.dll | codec/vorbis.c | LGPL | libvorbis, libogg (BSD-3-Clause) |
| mpg123 | codec/libmpg123_plugin.dll | codec/mpg123.c | LGPL | libmpg123 (LGPL-2.1) |
| araw | codec/libaraw_plugin.dll | codec/araw.c | LGPL | - |
| lpcm | codec/liblpcm_plugin.dll | codec/lpcm.c | LGPL | - |
| packetizer_copy | packetizer/libpacketizer_copy_plugin.dll | packetizer/copy.c | LGPL | - |
| packetizer_h264 | packetizer/libpacketizer_h264_plugin.dll | h264.c, h264_nal.c, h264_slice.c, hxxx_sei.c, hxxx_common.c | LGPL | - |
| packetizer_hevc | packetizer/libpacketizer_hevc_plugin.dll | hevc.c, hevc_nal.c, hxxx_sei.c, hxxx_common.c | LGPL | - |
| packetizer_mpeg4video | packetizer/libpacketizer_mpeg4video_plugin.dll | mpeg4video.c | LGPL | - |
| packetizer_mpeg4audio | packetizer/libpacketizer_mpeg4audio_plugin.dll | mpeg4audio.c | LGPL | - |
| packetizer_mpegaudio | packetizer/libpacketizer_mpegaudio_plugin.dll | mpegaudio.c | LGPL | - |
| packetizer_mpegvideo | packetizer/libpacketizer_mpegvideo_plugin.dll | mpegvideo.c | LGPL | - |
| packetizer_flac | packetizer/libpacketizer_flac_plugin.dll | flac.c | LGPL | - |
| packetizer_av1 | packetizer/libpacketizer_av1_plugin.dll | av1.c, av1_obu.c | LGPL | - |
| packetizer_a52 | packetizer/libpacketizer_a52_plugin.dll | a52.c (no liba52) | LGPL | - |
| packetizer_dts | packetizer/libpacketizer_dts_plugin.dll | dts.c, dts_header.c | LGPL | - |
| packetizer_mlp | packetizer/libpacketizer_mlp_plugin.dll | mlp.c | LGPL | - |
| packetizer_vc1 | packetizer/libpacketizer_vc1_plugin.dll | vc1.c | LGPL | - |
| audio_format | audio_filter/libaudio_format_plugin.dll | converter/format.c | LGPL | - |
| speex_resampler | audio_filter/libspeex_resampler_plugin.dll | resampler/speex.c | LGPL | speexdsp (BSD-3-Clause) |
| ugly_resampler | audio_filter/libugly_resampler_plugin.dll | resampler/ugly.c | LGPL | - |
| trivial_channel_mixer | audio_filter/libtrivial_channel_mixer_plugin.dll | channel_mixer/trivial.c | LGPL | - |
| simple_channel_mixer | audio_filter/libsimple_channel_mixer_plugin.dll | channel_mixer/simple.c | LGPL | - |
| float_mixer | audio_mixer/libfloat_mixer_plugin.dll | audio_mixer/float.c | LGPL | - |
| integer_mixer | audio_mixer/libinteger_mixer_plugin.dll | audio_mixer/integer.c | LGPL | - |
| mmdevice | audio_output/libmmdevice_plugin.dll | mmdevice.c | LGPL | system |
| wasapi | audio_output/libwasapi_plugin.dll | wasapi.c | LGPL | system |
| directsound | audio_output/libdirectsound_plugin.dll | directsound.c | LGPL | system |
| chain | video_chroma/libchain_plugin.dll | chain.c | LGPL | - |
| swscale | video_chroma/libswscale_plugin.dll | swscale.c, codec/avcodec/chroma.c | LGPL | FFmpeg libswscale (LGPL) |
| i420_rgb | video_chroma/libi420_rgb_plugin.dll | i420_rgb.c, i420_rgb8.c, i420_rgb16.c | LGPL | - |
| i420_rgb_sse2 | video_chroma/libi420_rgb_sse2_plugin.dll | i420_rgb.c, i420_rgb16_x86.c | LGPL | - |
| i420_yuy2 | video_chroma/libi420_yuy2_plugin.dll | i420_yuy2.c | LGPL | - |
| i420_yuy2_sse2 | video_chroma/libi420_yuy2_sse2_plugin.dll | i420_yuy2.c | LGPL | - |
| i420_nv12 | video_chroma/libi420_nv12_plugin.dll | i420_nv12.c, copy.c | LGPL | - |
| i420_10_p010 | video_chroma/libi420_10_p010_plugin.dll | i420_10_p010.c, copy.c | LGPL | - |
| yuy2_i420 | video_chroma/libyuy2_i420_plugin.dll | yuy2_i420.c | LGPL | - |
| i422_i420 | video_chroma/libi422_i420_plugin.dll | i422_i420.c | LGPL | - |
| grey_yuv | video_chroma/libgrey_yuv_plugin.dll | grey_yuv.c | LGPL | - |
| direct3d11 | video_output/libdirect3d11_plugin.dll | win32/{direct3d11,d3d11_quad,d3d11_shaders,common,events,win32touch}.c, d3d11_scaler.cpp, d3d11_tonemap.cpp (SPDX LGPL-2.1-or-later), sensors.cpp, video_chroma/{copy,d3d11_fmt}.c | LGPL | system |
| direct3d9 | video_output/libdirect3d9_plugin.dll | win32/{direct3d9,common,events,win32touch}.c, sensors.cpp, video_chroma/d3d9_fmt.c | LGPL | system |
| drawable | video_output/libdrawable_plugin.dll | video_output/drawable.c | LGPL | - |
| wgl | video_output/libwgl_plugin.dll | win32/wgl.c, opengl/{vout_helper,fragment_shaders,converter_sw}.c | LGPL | system OpenGL |
| glwin32 | video_output/libglwin32_plugin.dll | win32/{glwin32,common,events,win32touch}.c, sensors.cpp, opengl/*.c as wgl | LGPL | system OpenGL |
| wingdi | video_output/libwingdi_plugin.dll | win32/{wingdi,common,events,win32touch}.c, sensors.cpp | LGPL | system |
| glinterop_dxva2 | video_output/libglinterop_dxva2_plugin.dll | opengl/interop_dxva2.c | LGPL | system |

## Libraries statically linked into the bundled DLLs

Found in the DLLs (library strings / symbols) and VLC 3.0.24's contrib: libvlccore holds
libgcrypt + libgpg-error (update signature checks), libiconv and gettext's libintl; the
modules hold FFmpeg, libebml, libmatroska, libdvbpsi, mpg123, zlib, libogg, libvorbis, FLAC,
Opus, SpeexDSP, libgsm and OpenJPEG. Versions, licenses and the source tarballs attached to
each plugins release: NOTICE.txt and `libvlc-sources.txt` (hashes from VLC's contrib
SHA512SUMS, fetched by `scripts/fetch-libvlc-sources.sh`).

## FFmpeg inside libavcodec_plugin.dll / libswscale_plugin.dll

VLC 3.0.24's `contrib/src/ffmpeg/rules.mak` builds FFmpeg 8.1.2 with a base `FFMPEGCONF` of
`--enable-static --disable-shared ... --enable-libgsm ... --disable-avfilter ...` and never
adds `--enable-gpl`, `--enable-version3` or `--enable-nonfree`; `contrib/src/main.mak` only
gates packages that use `$(REQUIRE_GPL)` (FFmpeg's rules don't). GPL-only postproc is a
separate contrib package (`contrib/src/postproc`, `REQUIRE_GPL`) used only by
`libpostproc_plugin.dll`, which is **not** bundled. So the bundled libavcodec, libavutil and
libswscale are the LGPL-2.1+ configuration.

## What was not verified (open points)

- Header-only files (`*.h`) and a few helper `.cpp` files were not all read.
- The source lists of the helper libraries `libd3d11_common` / `libd3d9_common` are defined
  in a Makefile that could not be read; the files they are known to hold (`d3d11_fmt.c`,
  `dxgi_fmt.c`, `d3d9_fmt.c`) are LGPL.
- Licenses of external libraries other than FFmpeg (libebml, libmatroska, libdvbpsi, libogg,
  libvorbis, libFLAC, libopus, libmpg123, speexdsp, libgsm, openjpeg, zlib) are their
  well-known upstream licenses, not read from VideoLAN's contrib tree.
- Whether VideoLAN's build merges avformat into libavcodec_plugin.dll (`MERGE_FFMPEG`; those
  sources would be `demux/avformat/*.c`, LGPL in the VLC tree) was not confirmed.
- The `.asc` GPG signatures of the zips are not checked (only SHA-256).
