package waf

import "fmt"

// profiles is ordered. The order is part of the API: /devices lists it and the
// first entry is the default.
var profiles = []Profile{
	{
		Tag:            "windows-chrome",
		Name:           "Windows 10 x64, Chrome 128",
		UserAgent:      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
		AcceptLanguage: "en-US,en;q=0.9",
		Platform:       "Windows",
		Mobile:         false,
		Brands:         `"Not/A)Brand";v="8", "Chromium";v="128", "Google Chrome";v="128"`,
		Screen:         Screen{Width: 1920, Height: 1080, AvailHeight: 1080, Depth: 24},
		gpu:            0,
	},
	{
		Tag:            "mac-chrome",
		Name:           "macOS 14, Chrome 128",
		UserAgent:      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
		AcceptLanguage: "en-US,en;q=0.9",
		Platform:       "macOS",
		Mobile:         false,
		Brands:         `"Chromium";v="128", "Not;A=Brand";v="24", "Google Chrome";v="128"`,
		Screen:         Screen{Width: 1728, Height: 1117, AvailHeight: 1032, Depth: 30},
		gpu:            2,
	},
	{
		Tag:            "linux-chrome",
		Name:           "Ubuntu 22.04, Chrome 128",
		UserAgent:      "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
		AcceptLanguage: "en-US,en;q=0.9",
		Platform:       "Linux",
		Mobile:         false,
		Brands:         `"Not-A.Brand";v="99", "Chromium";v="128", "Google Chrome";v="128"`,
		Screen:         Screen{Width: 1920, Height: 1080, AvailHeight: 1053, Depth: 24},
		gpu:            3,
	},
	{
		Tag:            "android-chrome",
		Name:           "Android 14, Pixel 8, Chrome 128",
		UserAgent:      "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Mobile Safari/537.36",
		AcceptLanguage: "en-US,en;q=0.9",
		Platform:       "Android",
		Mobile:         true,
		Brands:         `"Not/A)Brand";v="8", "Chromium";v="128", "Google Chrome";v="128"`,
		Screen:         Screen{Width: 393, Height: 873, AvailHeight: 873, Depth: 24},
		gpu:            4,
	},
}

// Profiles returns a copy of the built-in identities.
func Profiles() []Profile {
	out := make([]Profile, len(profiles))
	copy(out, profiles)
	return out
}

// ProfileByTag looks a profile up. An empty tag returns the default profile.
func ProfileByTag(tag string) (Profile, error) {
	if tag == "" {
		return profiles[0], nil
	}
	for _, p := range profiles {
		if p.Tag == tag {
			return p, nil
		}
	}
	return Profile{}, fmt.Errorf("waf: unknown profile %q (have %s, %s, %s, %s)",
		tag, profiles[0].Tag, profiles[1].Tag, profiles[2].Tag, profiles[3].Tag)
}
