package waf

import (
	"encoding/json"
	"math/rand"
	"time"
)

const signalVersion = "2.4.0"

type plugin struct {
	Name string `json:"name"`
	Str  string `json:"str"`
}

var plugins = []plugin{
	{Name: "PDF Viewer", Str: "PDF Viewer "},
	{Name: "Chrome PDF Viewer", Str: "Chrome PDF Viewer "},
	{Name: "Chromium PDF Viewer", Str: "Chromium PDF Viewer "},
	{Name: "Microsoft Edge PDF Viewer", Str: "Microsoft Edge PDF Viewer "},
	{Name: "WebKit built-in PDF", Str: "WebKit built-in PDF "},
}

var pluginString = func() string {
	var s string
	for _, p := range plugins {
		s += p.Str
	}
	return s
}()

type gpu struct {
	Vendor     string   `json:"vendor"`
	Model      string   `json:"model"`
	Extensions []string `json:"extensions"`
}

// gpuPool mirrors the renderer strings a real browser reports. The extensions
// list is what ANGLE exposes for that backend; an empty or over-broad list is
// one of the easier signals to score against.
var gpuPool = []gpu{
	{
		Vendor: "Google Inc. (NVIDIA Corporation)",
		Model:  "ANGLE (NVIDIA Corporation, NVIDIA GeForce RTX 5070/PCIe/SSE2, OpenGL ES 3.2)",
		Extensions: []string{
			"ANGLE_instanced_arrays", "EXT_blend_minmax", "EXT_clip_control", "EXT_color_buffer_half_float",
			"EXT_depth_clamp", "EXT_disjoint_timer_query", "EXT_float_blend", "EXT_frag_depth",
			"EXT_polygon_offset_clamp", "EXT_shader_texture_lod", "EXT_texture_compression_bptc",
			"EXT_texture_compression_rgtc", "EXT_texture_filter_anisotropic", "EXT_texture_mirror_clamp_to_edge",
			"EXT_sRGB", "KHR_parallel_shader_compile", "OES_element_index_uint", "OES_fbo_render_mipmap",
			"OES_standard_derivatives", "OES_texture_float", "OES_texture_float_linear", "OES_texture_half_float",
			"OES_texture_half_float_linear", "OES_vertex_array_object", "WEBGL_blend_func_extended",
			"WEBGL_color_buffer_float", "WEBGL_compressed_texture_astc", "WEBGL_compressed_texture_etc",
			"WEBGL_compressed_texture_etc1", "WEBGL_compressed_texture_s3tc", "WEBGL_compressed_texture_s3tc_srgb",
			"WEBGL_debug_renderer_info", "WEBGL_debug_shaders", "WEBGL_depth_texture", "WEBGL_lose_context",
			"WEBGL_multi_draw", "WEBGL_polygon_mode",
		},
	},
	{
		Vendor: "Google Inc. (Microsoft)",
		Model:  "ANGLE (Microsoft, Microsoft Basic Render Driver (0x0000008C) Direct3D11 vs_5_0 ps_5_0, D3D11)",
		Extensions: []string{
			"ANGLE_instanced_arrays", "EXT_blend_minmax", "EXT_clip_control", "EXT_color_buffer_half_float",
			"EXT_depth_clamp", "EXT_float_blend", "EXT_frag_depth", "EXT_polygon_offset_clamp",
			"EXT_shader_texture_lod", "EXT_texture_compression_bptc", "EXT_texture_compression_rgtc",
			"EXT_texture_filter_anisotropic", "EXT_texture_mirror_clamp_to_edge", "EXT_sRGB",
			"KHR_parallel_shader_compile", "OES_element_index_uint", "OES_fbo_render_mipmap",
			"OES_standard_derivatives", "OES_texture_float", "OES_texture_float_linear", "OES_texture_half_float",
			"OES_texture_half_float_linear", "OES_vertex_array_object", "WEBGL_blend_func_extended",
			"WEBGL_color_buffer_float", "WEBGL_compressed_texture_s3tc", "WEBGL_compressed_texture_s3tc_srgb",
			"WEBGL_debug_renderer_info", "WEBGL_debug_shaders", "WEBGL_depth_texture", "WEBGL_draw_buffers",
			"WEBGL_lose_context", "WEBGL_multi_draw", "WEBGL_polygon_mode",
		},
	},
	{
		Vendor: "Google Inc. (Apple)",
		Model:  "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)",
		Extensions: []string{
			"ANGLE_instanced_arrays", "EXT_blend_minmax", "EXT_clip_control", "EXT_color_buffer_float",
			"EXT_color_buffer_half_float", "EXT_depth_clamp", "EXT_float_blend", "EXT_frag_depth",
			"EXT_polygon_offset_clamp", "EXT_shader_texture_lod", "EXT_texture_compression_bptc",
			"EXT_texture_compression_rgtc", "EXT_texture_filter_anisotropic", "EXT_texture_mirror_clamp_to_edge",
			"EXT_sRGB", "KHR_parallel_shader_compile", "OES_element_index_uint", "OES_fbo_render_mipmap",
			"OES_standard_derivatives", "OES_texture_float", "OES_texture_float_linear", "OES_texture_half_float",
			"OES_texture_half_float_linear", "OES_vertex_array_object", "WEBGL_blend_func_extended",
			"WEBGL_color_buffer_float", "WEBGL_compressed_texture_astc", "WEBGL_compressed_texture_etc",
			"WEBGL_compressed_texture_etc1", "WEBGL_compressed_texture_s3tc", "WEBGL_compressed_texture_s3tc_srgb",
			"WEBGL_debug_renderer_info", "WEBGL_debug_shaders", "WEBGL_depth_texture", "WEBGL_lose_context",
			"WEBGL_multi_draw", "WEBGL_polygon_mode",
		},
	},
	{
		Vendor: "Google Inc. (Intel)",
		Model:  "ANGLE (Intel, Mesa Intel(R) UHD Graphics 620 (KBL GT2), OpenGL 4.6)",
		Extensions: []string{
			"ANGLE_instanced_arrays", "EXT_blend_minmax", "EXT_clip_control", "EXT_color_buffer_half_float",
			"EXT_depth_clamp", "EXT_disjoint_timer_query", "EXT_float_blend", "EXT_frag_depth",
			"EXT_polygon_offset_clamp", "EXT_shader_texture_lod", "EXT_texture_compression_bptc",
			"EXT_texture_compression_rgtc", "EXT_texture_filter_anisotropic", "EXT_texture_mirror_clamp_to_edge",
			"EXT_sRGB", "KHR_parallel_shader_compile", "OES_element_index_uint", "OES_fbo_render_mipmap",
			"OES_standard_derivatives", "OES_texture_float", "OES_texture_float_linear", "OES_texture_half_float",
			"OES_texture_half_float_linear", "OES_vertex_array_object", "WEBGL_blend_func_extended",
			"WEBGL_color_buffer_float", "WEBGL_compressed_texture_etc", "WEBGL_compressed_texture_etc1",
			"WEBGL_compressed_texture_s3tc", "WEBGL_compressed_texture_s3tc_srgb", "WEBGL_debug_renderer_info",
			"WEBGL_debug_shaders", "WEBGL_depth_texture", "WEBGL_lose_context", "WEBGL_multi_draw",
			"WEBGL_polygon_mode",
		},
	},
	{
		Vendor: "Google Inc. (Qualcomm)",
		Model:  "ANGLE (Qualcomm, Adreno (TM) 740, OpenGL ES 3.2)",
		Extensions: []string{
			"ANGLE_instanced_arrays", "EXT_blend_minmax", "EXT_clip_control", "EXT_color_buffer_half_float",
			"EXT_depth_clamp", "EXT_float_blend", "EXT_frag_depth", "EXT_polygon_offset_clamp",
			"EXT_shader_texture_lod", "EXT_texture_compression_bptc", "EXT_texture_compression_rgtc",
			"EXT_texture_filter_anisotropic", "EXT_texture_mirror_clamp_to_edge", "EXT_sRGB",
			"KHR_parallel_shader_compile", "OES_element_index_uint", "OES_fbo_render_mipmap",
			"OES_standard_derivatives", "OES_texture_float", "OES_texture_float_linear", "OES_texture_half_float",
			"OES_texture_half_float_linear", "OES_vertex_array_object", "WEBGL_blend_func_extended",
			"WEBGL_color_buffer_float", "WEBGL_compressed_texture_astc", "WEBGL_compressed_texture_etc",
			"WEBGL_compressed_texture_etc1", "WEBGL_debug_renderer_info", "WEBGL_debug_shaders",
			"WEBGL_depth_texture", "WEBGL_lose_context", "WEBGL_multi_draw",
		},
	},
}

// canvasBins is the histogram a 1080p Chrome window produces from the
// challenge's canvas probe. The shape matters more than the exact values, so
// each bin is jittered by a magnitude-appropriate amount at build time.
var canvasBins = []int{
	14469, 36, 41, 46, 47, 49, 28, 22, 44, 24, 38, 15, 39, 49, 32, 42, 31, 29, 22, 33,
	32, 27, 40, 28, 47, 12, 31, 32, 42, 20, 27, 35, 118, 22, 22, 31, 22, 13, 27, 26,
	27, 17, 27, 33, 15, 29, 29, 30, 33, 32, 27, 38, 31, 16, 35, 23, 22, 24, 19, 18,
	25, 23, 20, 22, 102, 15, 22, 13, 19, 19, 18, 24, 13, 26, 10, 15, 26, 16, 14, 19,
	16, 20, 18, 26, 18, 49, 15, 19, 24, 22, 19, 17, 15, 20, 21, 22, 103, 27, 50, 38,
	55, 31, 496, 25, 19, 15, 25, 24, 18, 53, 32, 13, 19, 19, 21, 20, 29, 18, 28, 30,
	19, 15, 14, 23, 28, 12, 33, 131, 41, 35, 33, 29, 8, 15, 13, 17, 28, 33, 41, 21,
	35, 23, 26, 33, 19, 20, 74, 34, 12, 24, 15, 20, 19, 71, 20, 9, 20, 18, 22, 84,
	20, 19, 27, 7, 31, 18, 21, 24, 13, 14, 40, 20, 39, 16, 27, 24, 29, 17, 18, 27,
	16, 14, 16, 26, 13, 17, 14, 22, 20, 15, 20, 99, 15, 9, 18, 16, 15, 20, 31, 13,
	28, 35, 27, 48, 52, 48, 33, 47, 32, 47, 42, 13, 28, 21, 25, 26, 30, 25, 15, 23,
	21, 27, 24, 115, 41, 30, 16, 20, 26, 17, 24, 36, 24, 32, 24, 60, 28, 33, 25, 37,
	48, 32, 31, 26, 19, 51, 34, 50, 31, 43, 43, 53, 76, 57, 50, 13659,
}

type canvas struct {
	Hash          int   `json:"hash"`
	EmailHash     any   `json:"emailHash"`
	HistogramBins []int `json:"histogramBins"`
}

func randomCanvas(rng *rand.Rand) canvas {
	bins := make([]int, len(canvasBins))
	for i, n := range canvasBins {
		switch {
		case n > 500:
			bins[i] = n + rng.Intn(401) - 200
		case n > 80:
			bins[i] = n + rng.Intn(31) - 15
		default:
			v := n + rng.Intn(7) - 3
			if v < 1 {
				v = 1
			}
			bins[i] = v
		}
	}
	return canvas{
		Hash:          100000000 + rng.Intn(900000000),
		EmailHash:     nil,
		HistogramBins: bins,
	}
}

type cssCapabilities struct {
	TextShadow       int `json:"textShadow"`
	WebkitTextStroke int `json:"WebkitTextStroke"`
	BoxShadow        int `json:"boxShadow"`
	BorderRadius     int `json:"borderRadius"`
	BorderImage      int `json:"borderImage"`
	Opacity          int `json:"opacity"`
	Transform        int `json:"transform"`
	Transition       int `json:"transition"`
}

type jsCapabilities struct {
	Audio        bool   `json:"audio"`
	Geolocation  bool   `json:"geolocation"`
	LocalStorage string `json:"localStorage"`
	Touch        bool   `json:"touch"`
	Video        bool   `json:"video"`
	WebWorker    bool   `json:"webWorker"`
}

type capabilities struct {
	CSS     cssCapabilities `json:"css"`
	JS      jsCapabilities  `json:"js"`
	Elapsed int             `json:"elapsed"`
}

type mathConstants struct {
	Tan string `json:"tan"`
	Sin string `json:"sin"`
	Cos string `json:"cos"`
}

type wdProperties struct {
	Document  []any `json:"document"`
	Window    []any `json:"window"`
	Navigator []any `json:"navigator"`
}

type phantomProperties struct {
	Window []any `json:"window"`
}

type automation struct {
	WD struct {
		Properties wdProperties `json:"properties"`
	} `json:"wd"`
	Phantom struct {
		Properties phantomProperties `json:"properties"`
	} `json:"phantom"`
}

type stealth struct {
	T1  int  `json:"t1"`
	T2  int  `json:"t2"`
	I   int  `json:"i"`
	MTE int  `json:"mte"`
	MTD bool `json:"mtd"`
}

type cryptoCapabilities struct {
	Crypto          int  `json:"crypto"`
	Subtle          int  `json:"subtle"`
	Encrypt         bool `json:"encrypt"`
	Decrypt         bool `json:"decrypt"`
	WrapKey         bool `json:"wrapKey"`
	UnwrapKey       bool `json:"unwrapKey"`
	Sign            bool `json:"sign"`
	Verify          bool `json:"verify"`
	Digest          bool `json:"digest"`
	DeriveBits      bool `json:"deriveBits"`
	DeriveKey       bool `json:"deriveKey"`
	GetRandomValues bool `json:"getRandomValues"`
	RandomUUID      bool `json:"randomUUID"`
}

type be struct {
	SI bool `json:"si"`
}

// signal is the browser telemetry document. Field order is not part of the
// protocol (the verifier parses JSON), but keeping it stable makes captured
// blobs diffable, which is how new fields get noticed after a challenge.js
// update.
type signal struct {
	Metrics         map[string]int     `json:"metrics"`
	Start           int64              `json:"start"`
	FlashVersion    any                `json:"flashVersion"`
	Plugins         []plugin           `json:"plugins"`
	DupedPlugins    string             `json:"dupedPlugins"`
	ScreenInfo      string             `json:"screenInfo"`
	Referrer        string             `json:"referrer"`
	UserAgent       string             `json:"userAgent"`
	Location        string             `json:"location"`
	WebDriver       bool               `json:"webDriver"`
	Capabilities    capabilities       `json:"capabilities"`
	GPU             gpu                `json:"gpu"`
	DNT             any                `json:"dnt"`
	Math            mathConstants      `json:"math"`
	Automation      automation         `json:"automation"`
	Stealth         stealth            `json:"stealth"`
	Crypto          cryptoCapabilities `json:"crypto"`
	Canvas          canvas             `json:"canvas"`
	FormDetected    bool               `json:"formDetected"`
	NumForms        int                `json:"numForms"`
	NumFormElements int                `json:"numFormElements"`
	BE              be                 `json:"be"`
	End             int64              `json:"end"`
	Errors          []any              `json:"errors"`
	Version         string             `json:"version"`
	ID              string             `json:"id"`
}

// buildSignal assembles the document. location is the page URL with a trailing
// slash, matching what document.location.href reports.
func buildSignal(p Profile, rng *rand.Rand, location string, fp map[string]int, now time.Time) signal {
	elapsed := 4
	if v, ok := fp["capabilities"]; ok && v > 0 {
		elapsed = v
	}

	g := gpuPool[p.gpu%len(gpuPool)]

	automationBlock := automation{}
	automationBlock.WD.Properties.Document = []any{}
	automationBlock.WD.Properties.Window = []any{}
	automationBlock.WD.Properties.Navigator = []any{}
	automationBlock.Phantom.Properties.Window = []any{}

	start := now.UnixMilli()
	return signal{
		Metrics:      fp,
		Start:        start,
		FlashVersion: nil,
		Plugins:      plugins,
		DupedPlugins: pluginString + "||" + p.ScreenInfo(),
		ScreenInfo:   p.ScreenInfo(),
		Referrer:     "",
		UserAgent:    p.UserAgent,
		Location:     location,
		WebDriver:    false,
		Capabilities: capabilities{
			CSS: cssCapabilities{
				TextShadow:       1,
				WebkitTextStroke: 1,
				BoxShadow:        1,
				BorderRadius:     1,
				BorderImage:      1,
				Opacity:          1,
				Transform:        1,
				Transition:       1,
			},
			JS: jsCapabilities{
				Audio:        true,
				Geolocation:  true,
				LocalStorage: "supported",
				Touch:        p.Mobile,
				Video:        true,
				WebWorker:    true,
			},
			Elapsed: elapsed,
		},
		GPU: g,
		DNT: nil,
		Math: mathConstants{
			Tan: "-1.4214488238747245",
			Sin: "0.8178819121159085",
			Cos: "-0.5753861119575491",
		},
		Automation: automationBlock,
		Stealth: stealth{
			T1: 0,
			T2: 0,
			I:  1,
		},
		Crypto: cryptoCapabilities{
			Crypto:          1,
			Subtle:          1,
			Encrypt:         true,
			Decrypt:         true,
			WrapKey:         true,
			UnwrapKey:       true,
			Sign:            true,
			Verify:          true,
			Digest:          true,
			DeriveBits:      true,
			DeriveKey:       true,
			GetRandomValues: true,
			RandomUUID:      true,
		},
		Canvas:          randomCanvas(rng),
		FormDetected:    false,
		NumForms:        0,
		NumFormElements: 0,
		BE:              be{SI: false},
		End:             start + 1,
		Errors:          []any{},
		Version:         signalVersion,
		ID:              newUUID(),
	}
}

// signalJSON is a convenience for audit tooling that wants the document as
// bytes without re-implementing the struct.
func signalJSON(s signal) ([]byte, error) {
	return json.Marshal(s)
}
