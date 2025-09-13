package main

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// TokenResponse holds the extracted tokens
type TokenResponse struct {
	XSRFToken  string
	JSESSId    string
	RawCookies []string
}

// LoginCredentials holds the user login information
type LoginCredentials struct {
	Identifier string // email or username
	Password   string
	RememberMe bool
}

// LoginResponse holds the result of login attempt
type LoginResponse struct {
	Success    bool
	StatusCode int
	Location   string // redirect location if successful
	Cookies    []string
	Error      string
}

// extractTokenFromCookie extracts the token value from a Set-Cookie header
func extractTokenFromCookie(cookieHeader string) string {
	// Split by semicolon to get the first part (name=value)
	parts := strings.Split(cookieHeader, ";")
	if len(parts) > 0 {
		// Split by = to get value part
		nameValue := strings.Split(parts[0], "=")
		if len(nameValue) == 2 {
			return nameValue[1]
		}
	}
	return ""
}

// extractTokens makes the request and extracts tokens from response
func extractTokens() (*TokenResponse, error) {
	// Create the request
	req, err := http.NewRequest("GET", "https://jobinja.ir/login/user", nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %v", err)
	}

	// Set headers to mimic the browser request
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8")
	req.Header.Set("Accept-Encoding", "gzip, deflate, br, zstd")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Pragma", "no-cache")
	req.Header.Set("Sec-Ch-Ua", `"Not;A=Brand";v="99", "Brave";v="139", "Chromium";v="139"`)
	req.Header.Set("Sec-Ch-Ua-Mobile", "?0")
	req.Header.Set("Sec-Ch-Ua-Platform", `"Linux"`)
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Site", "none")
	req.Header.Set("Sec-Fetch-User", "?1")
	req.Header.Set("Sec-Gpc", "1")
	req.Header.Set("Upgrade-Insecure-Requests", "1")
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.0.0 Safari/537.36")

	// Create HTTP client
	client := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // Don't follow redirects
		},
	}

	// Send the request
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to send request: %v", err)
	}
	defer resp.Body.Close()

	// Read response body (optional, just to consume it)
	_, err = io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %v", err)
	}

	// Extract tokens from Set-Cookie headers
	tokenResp := &TokenResponse{
		RawCookies: resp.Header["Set-Cookie"],
	}

	for _, cookie := range resp.Header["Set-Cookie"] {
		if strings.HasPrefix(cookie, "XSRF-TOKEN=") {
			tokenResp.XSRFToken = extractTokenFromCookie(cookie)
		} else if strings.HasPrefix(cookie, "JSESSID=") {
			tokenResp.JSESSId = extractTokenFromCookie(cookie)
		}
	}

	return tokenResp, nil
}

// decodeToken attempts to URL decode a token (since they might be URL encoded)
func decodeToken(token string) (string, error) {
	decoded, err := url.QueryUnescape(token)
	if err != nil {
		return token, err // Return original if decode fails
	}
	return decoded, nil
}

// extractCSRFTokenFromHTML extracts the CSRF token from HTML form
func extractCSRFTokenFromHTML(html string) (string, error) {
	// Look for the _token input field in the HTML
	// Pattern: <input type="hidden" name="_token" value="TOKEN_VALUE">
	re := regexp.MustCompile(`<input[^>]*name=["']_token["'][^>]*value=["']([^"']+)["']`)
	matches := re.FindStringSubmatch(html)
	if len(matches) >= 2 {
		return matches[1], nil
	}

	// Alternative pattern: value comes before name
	re2 := regexp.MustCompile(`<input[^>]*value=["']([^"']+)["'][^>]*name=["']_token["']`)
	matches2 := re2.FindStringSubmatch(html)
	if len(matches2) >= 2 {
		return matches2[1], nil
	}

	return "", fmt.Errorf("CSRF token not found in HTML")
}

// getLoginFormWithTokens fetches the login form and extracts both cookies and CSRF token
func getLoginFormWithTokens() (*TokenResponse, string, error) {
	// First, get the login page to extract tokens and CSRF
	tokens, err := extractTokens()
	if err != nil {
		return nil, "", fmt.Errorf("failed to extract cookies: %v", err)
	}

	// Create HTTP client with cookie jar
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, "", fmt.Errorf("failed to create cookie jar: %v", err)
	}

	client := &http.Client{
		Jar: jar,
	}

	// Set the cookies we got from the first request
	baseURL, _ := url.Parse("https://jobinja.ir")
	var cookies []*http.Cookie
	if tokens.XSRFToken != "" {
		cookies = append(cookies, &http.Cookie{
			Name:   "XSRF-TOKEN",
			Value:  tokens.XSRFToken,
			Domain: ".jobinja.ir",
			Path:   "/",
		})
	}
	if tokens.JSESSId != "" {
		cookies = append(cookies, &http.Cookie{
			Name:     "JSESSID",
			Value:    tokens.JSESSId,
			Domain:   ".jobinja.ir",
			Path:     "/",
			HttpOnly: true,
		})
	}
	client.Jar.SetCookies(baseURL, cookies)

	// Make another GET request to get the HTML with CSRF token
	req, err := http.NewRequest("GET", "https://jobinja.ir/login/user", nil)
	if err != nil {
		return nil, "", fmt.Errorf("failed to create HTML request: %v", err)
	}

	// Set headers
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8")
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.0.0 Safari/537.36")

	resp, err := client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("failed to get HTML: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, "", fmt.Errorf("failed to read HTML: %v", err)
	}

	// Extract CSRF token from HTML
	csrfToken, err := extractCSRFTokenFromHTML(string(body))
	if err != nil {
		return nil, "", fmt.Errorf("failed to extract CSRF token: %v", err)
	}

	return tokens, csrfToken, nil
}

// performLogin performs the actual login using extracted tokens
func performLogin(tokens *TokenResponse, csrfToken string, creds *LoginCredentials) (*LoginResponse, error) {
	// Create cookie jar to handle cookies
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create cookie jar: %v", err)
	}

	// Create HTTP client with cookie jar
	client := &http.Client{
		Jar: jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // Don't follow redirects
		},
	}

	// Parse the base URL for cookie setting
	baseURL, _ := url.Parse("https://jobinja.ir")

	// Set the extracted cookies
	var cookies []*http.Cookie
	if tokens.XSRFToken != "" {
		cookies = append(cookies, &http.Cookie{
			Name:   "XSRF-TOKEN",
			Value:  tokens.XSRFToken,
			Domain: ".jobinja.ir",
			Path:   "/",
		})
	}
	if tokens.JSESSId != "" {
		cookies = append(cookies, &http.Cookie{
			Name:     "JSESSID",
			Value:    tokens.JSESSId,
			Domain:   ".jobinja.ir",
			Path:     "/",
			HttpOnly: true,
		})
	}
	client.Jar.SetCookies(baseURL, cookies)

	// Note: csrfToken is now passed as a parameter from the HTML parsing

	// Prepare form data
	formData := url.Values{}
	formData.Set("_token", csrfToken) // Use the CSRF token extracted from HTML
	formData.Set("redirect_url", "")
	formData.Set("identifier", creds.Identifier)
	formData.Set("password", creds.Password)
	if creds.RememberMe {
		formData.Set("remember_me", "on")
	}

	// Create the POST request
	req, err := http.NewRequest("POST", "https://jobinja.ir/login/user", strings.NewReader(formData.Encode()))
	if err != nil {
		return nil, fmt.Errorf("failed to create login request: %v", err)
	}

	// Set headers to mimic the browser request
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8")
	req.Header.Set("Accept-Encoding", "gzip, deflate, br, zstd")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Cache-Control", "max-age=0")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://jobinja.ir")
	req.Header.Set("Referer", "https://jobinja.ir/login/user")
	req.Header.Set("Sec-Ch-Ua", `"Not;A=Brand";v="99", "Brave";v="139", "Chromium";v="139"`)
	req.Header.Set("Sec-Ch-Ua-Mobile", "?0")
	req.Header.Set("Sec-Ch-Ua-Platform", `"Linux"`)
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Sec-Fetch-User", "?1")
	req.Header.Set("Sec-Gpc", "1")
	req.Header.Set("Upgrade-Insecure-Requests", "1")
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.0.0 Safari/537.36")

	// Send the login request
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to send login request: %v", err)
	}
	defer resp.Body.Close()

	// Read response body (optional, for debugging)
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %v", err)
	}

	// Prepare login response
	loginResp := &LoginResponse{
		StatusCode: resp.StatusCode,
		Cookies:    resp.Header["Set-Cookie"],
	}

	// Check if login was successful (302 redirect indicates success)
	if resp.StatusCode == 302 {
		loginResp.Success = true
		loginResp.Location = resp.Header.Get("Location")
	} else {
		loginResp.Success = false
		loginResp.Error = fmt.Sprintf("Login failed with status %d. Response: %s", resp.StatusCode, string(body)[:200]) // First 200 chars
	}

	return loginResp, nil
}

// loginWithCredentials performs the complete login flow: extract tokens + login
func loginWithCredentials(creds *LoginCredentials) (*LoginResponse, error) {
	fmt.Println("🔐 Starting login process...")

	// Step 1: Extract tokens and CSRF token from HTML
	fmt.Println("📋 Step 1: Extracting tokens and CSRF token...")
	tokens, csrfToken, err := getLoginFormWithTokens()
	if err != nil {
		return nil, fmt.Errorf("failed to extract tokens: %v", err)
	}

	if tokens.XSRFToken == "" || tokens.JSESSId == "" {
		return nil, fmt.Errorf("missing required tokens (XSRF: %v, JSESSID: %v)", tokens.XSRFToken != "", tokens.JSESSId != "")
	}

	if csrfToken == "" {
		return nil, fmt.Errorf("CSRF token not found")
	}

	fmt.Printf("✅ Tokens extracted successfully\n")
	fmt.Printf("🔑 CSRF Token: %s\n", csrfToken[:20]+"...") // Show first 20 chars

	// Step 2: Perform login
	fmt.Println("🚀 Step 2: Performing login...")
	loginResp, err := performLogin(tokens, csrfToken, creds)
	if err != nil {
		return nil, fmt.Errorf("login failed: %v", err)
	}

	return loginResp, nil
}

// loadEnvFile loads environment variables from .env file
func loadEnvFile(filename string) error {
	file, err := os.Open(filename)
	if err != nil {
		return fmt.Errorf("failed to open %s: %v", filename, err)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		
		// Skip empty lines and comments
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Parse KEY=VALUE format
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}

		key := strings.TrimSpace(parts[0])
		value := strings.TrimSpace(parts[1])
		
		// Set environment variable
		os.Setenv(key, value)
	}

	return scanner.Err()
}

// getCredentialsFromEnv loads credentials from environment variables
func getCredentialsFromEnv() (*LoginCredentials, error) {
	// Load .env file if it exists
	if err := loadEnvFile(".env"); err != nil {
		fmt.Printf("⚠️  Warning: Could not load .env file: %v\n", err)
		fmt.Println("ℹ️  Using environment variables or defaults...")
	}

	// Get credentials from environment variables
	email := os.Getenv("JOBINJA_EMAIL")
	password := os.Getenv("JOBINJA_PASSWORD")
	rememberMeStr := os.Getenv("JOBINJA_REMEMBER_ME")

	// Validate required fields
	if email == "" {
		return nil, fmt.Errorf("JOBINJA_EMAIL environment variable is required")
	}
	if password == "" {
		return nil, fmt.Errorf("JOBINJA_PASSWORD environment variable is required")
	}

	// Parse remember me (default to true if not set)
	rememberMe := true
	if rememberMeStr != "" {
		parsed, err := strconv.ParseBool(rememberMeStr)
		if err != nil {
			fmt.Printf("⚠️  Warning: Invalid JOBINJA_REMEMBER_ME value '%s', using default (true)\n", rememberMeStr)
		} else {
			rememberMe = parsed
		}
	}

	return &LoginCredentials{
		Identifier: email,
		Password:   password,
		RememberMe: rememberMe,
	}, nil
}

func main() {
	fmt.Println("🔍 Extracting tokens from jobinja.ir...")
	fmt.Println("Making GET request to: https://jobinja.ir/login/user")
	fmt.Println()

	// Extract tokens
	tokenResp, err := extractTokens()
	if err != nil {
		fmt.Printf("❌ Error: %v\n", err)
		return
	}

	// Display results
	fmt.Println("✅ Request successful!")
	fmt.Println("📋 Extracted Tokens:")
	fmt.Println(strings.Repeat("-", 50))

	if tokenResp.XSRFToken != "" {
		decoded, _ := decodeToken(tokenResp.XSRFToken)
		fmt.Printf("🔐 XSRF-TOKEN:\n%s\n\n", decoded)
	} else {
		fmt.Println("⚠️  XSRF-TOKEN not found in response")
	}

	if tokenResp.JSESSId != "" {
		decoded, _ := decodeToken(tokenResp.JSESSId)
		fmt.Printf("🎫 JSESSID:\n%s\n\n", decoded)
	} else {
		fmt.Println("⚠️  JSESSID not found in response")
	}

	// Display raw cookies for debugging
	fmt.Println("🍪 Raw Set-Cookie Headers:")
	fmt.Println(strings.Repeat("-", 50))
	for i, cookie := range tokenResp.RawCookies {
		fmt.Printf("[%d] %s\n", i+1, cookie)
	}

	if len(tokenResp.RawCookies) == 0 {
		fmt.Println("⚠️  No Set-Cookie headers found in response")
	}

	fmt.Println("\n" + strings.Repeat("=", 60))
	fmt.Println("🔐 TESTING LOGIN FUNCTIONALITY")
	fmt.Println(strings.Repeat("=", 60))

	// Load credentials from .env file
	fmt.Println("📁 Loading credentials from .env file...")
	creds, err := getCredentialsFromEnv()
	if err != nil {
		fmt.Printf("❌ Failed to load credentials: %v\n", err)
		fmt.Println("💡 Make sure you have a .env file with JOBINJA_EMAIL and JOBINJA_PASSWORD")
		return
	}
	fmt.Printf("✅ Loaded credentials for: %s\n", creds.Identifier)

	// Perform login
	loginResult, err := loginWithCredentials(creds)
	if err != nil {
		fmt.Printf("❌ Login Error: %v\n", err)
		return
	}

	// Display login results
	fmt.Println("\n📊 LOGIN RESULTS:")
	fmt.Println(strings.Repeat("-", 40))
	fmt.Printf("✅ Success: %v\n", loginResult.Success)
	fmt.Printf("📊 Status Code: %d\n", loginResult.StatusCode)
	if loginResult.Location != "" {
		fmt.Printf("🔗 Redirect Location: %s\n", loginResult.Location)
	}
	if loginResult.Error != "" {
		fmt.Printf("⚠️  Error: %s\n", loginResult.Error)
	}

	fmt.Printf("\n🍪 New Cookies Received (%d):\n", len(loginResult.Cookies))
	fmt.Println(strings.Repeat("-", 40))
	for i, cookie := range loginResult.Cookies {
		// Show only first 100 chars of each cookie for readability
		cookiePreview := cookie
		if len(cookiePreview) > 100 {
			cookiePreview = cookiePreview[:100] + "..."
		}
		fmt.Printf("[%d] %s\n", i+1, cookiePreview)
	}

	if loginResult.Success {
		fmt.Println("\n🎉 LOGIN SUCCESSFUL! You are now authenticated.")
	} else {
		fmt.Println("\n💥 LOGIN FAILED. Check your credentials and try again.")
	}
}
