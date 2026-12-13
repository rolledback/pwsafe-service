import { useState } from "react";
import githubLogo from "../assets/github-mark.svg";
import { useFaviconContext } from "../context/FaviconContext";

type Theme = "light" | "dark";

function Footer() {
  const { faviconDataUrl, cycleFavicon } = useFaviconContext();
  const [theme, setTheme] = useState<Theme>(() => (document.documentElement.dataset.theme === "dark" ? "dark" : "light"));

  const toggleTheme = () => {
    const nextTheme = theme === "light" ? "dark" : "light";
    document.documentElement.dataset.theme = nextTheme;
    try {
      localStorage.setItem("pwsafe-theme", nextTheme);
    } catch (error) {
      console.warn("Unable to save theme preference", error);
    }
    setTheme(nextTheme);
  };

  return (
    <footer className="app-footer">
      <img src={faviconDataUrl} alt="Favicon" className="favicon-icon" onClick={cycleFavicon} />
      <span className="footer-separator"></span>
      <a href="https://github.com/rolledback/pwsafe-service" target="_blank" rel="noopener noreferrer" className="github-link">
        <img src={githubLogo} alt="GitHub" className="github-logo" />
      </a>
      <span className="footer-separator"></span>
      <button
        type="button"
        className="theme-toggle"
        onClick={toggleTheme}
        aria-label={`Switch to ${theme === "light" ? "dark" : "light"} theme`}
        title={`Switch to ${theme === "light" ? "dark" : "light"} theme`}
      >
        <svg viewBox="0 0 32 32" aria-hidden="true">
          {theme === "light" ? (
            <>
              <circle className="theme-toggle-sun" cx="16" cy="16" r="6" />
              <path
                className="theme-toggle-rays"
                d="M16 3v4m0 18v4M3 16h4m18 0h4M6.8 6.8l2.8 2.8m12.8 12.8 2.8 2.8m0-18.4-2.8 2.8M9.6 22.4l-2.8 2.8"
              />
            </>
          ) : (
            <path className="theme-toggle-moon" d="M24.5 21.5A11 11 0 0 1 10.5 7.5 11 11 0 1 0 24.5 21.5Z" />
          )}
        </svg>
      </button>
    </footer>
  );
}

export default Footer;
