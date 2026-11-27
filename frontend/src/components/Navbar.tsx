"use client";

import React from "react";
import Link from "next/link";
import { Shield, Sun, Moon, LogOut, Upload, History, GitCompare, Settings } from "lucide-react";
import { useAuthContext } from "@/app/providers";
import { useTheme } from "@/app/providers";
import { Button } from "@/components/ui";

export default function Navbar() {
  const { user, logout } = useAuthContext();
  const { theme, toggle } = useTheme();

  return (
    <nav className="fixed inset-x-0 top-0 z-50 h-16 border-b bg-background/80 backdrop-blur-sm">
      <div className="mx-auto flex h-full max-w-7xl items-center justify-between px-4">
        {/* Logo */}
        <Link href="/" className="flex items-center gap-2 font-bold text-lg">
          <Shield className="h-6 w-6 text-primary" />
          <span>FileGuard</span>
        </Link>

        {/* Nav links */}
        {user && (
          <div className="hidden items-center gap-1 md:flex">
            <Link href="/dashboard">
              <Button variant="ghost" size="sm">
                <Upload className="h-4 w-4 mr-1" />
                Upload
              </Button>
            </Link>
            <Link href="/history">
              <Button variant="ghost" size="sm">
                <History className="h-4 w-4 mr-1" />
                History
              </Button>
            </Link>
            <Link href="/compare">
              <Button variant="ghost" size="sm">
                <GitCompare className="h-4 w-4 mr-1" />
                Compare
              </Button>
            </Link>
            <Link href="/settings">
              <Button variant="ghost" size="sm">
                <Settings className="h-4 w-4 mr-1" />
                Settings
              </Button>
            </Link>
          </div>
        )}

        {/* Right actions */}
        <div className="flex items-center gap-2">
          <Button variant="ghost" size="icon" onClick={toggle} aria-label="Toggle theme">
            {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          </Button>
          {user ? (
            <>
              <span className="hidden text-sm text-muted-foreground md:block">{user.email}</span>
              <Button variant="ghost" size="icon" onClick={logout} aria-label="Logout">
                <LogOut className="h-4 w-4" />
              </Button>
            </>
          ) : (
            <>
              <Link href="/login">
                <Button variant="ghost" size="sm">
                  Login
                </Button>
              </Link>
              <Link href="/register">
                <Button size="sm">Get Started</Button>
              </Link>
            </>
          )}
        </div>
      </div>
    </nav>
  );
}
