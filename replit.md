# Network Vulnerability Scanner

## Overview

This is an industry-grade network vulnerability scanner that combines a React/TypeScript frontend with an Express.js/Node.js backend. The application allows users to scan local networks for security vulnerabilities, identify devices, detect open ports, and assess risk levels in real-time. It features a professional dark-themed cybersecurity dashboard with live progress tracking and comprehensive vulnerability reporting.

## Recent Changes (August 2, 2025)

- **Enhanced OS Detection**: Implemented service-pattern-based OS fingerprinting that works without root privileges
- **Improved Vulnerability Database**: Added comprehensive CVE patterns for SSH, web servers, databases, and Windows services
- **Better Service Detection**: Enhanced nmap integration with version detection and service identification
- **Scan Intensity Options**: Implemented variable port coverage (100-65535 ports) based on scan intensity
- **Real-time Progress**: Fixed WebSocket communication for live scan updates with percentage completion
- **Production Ready**: Configured TCP connect scans instead of SYN scans for non-privileged operation

## User Preferences

Preferred communication style: Simple, everyday language.

## System Architecture

### Frontend Architecture
- **Framework**: React 18 with TypeScript for type safety
- **UI Framework**: Tailwind CSS with shadcn/ui component library for consistent styling
- **State Management**: React hooks and TanStack Query for server state management
- **Build Tool**: Vite for fast development and optimized production builds
- **Design System**: Custom cybersecurity-themed dark mode with blue accent colors
- **Real-time Communication**: WebSocket connection for live scan progress updates

### Backend Architecture
- **Runtime**: Node.js with Express.js framework
- **Language**: TypeScript with ESM modules
- **WebSocket Server**: Native WebSocket implementation for real-time communication
- **Process Management**: Child process spawning for Python scanner integration
- **Network Detection**: Auto-detection of local network ranges using OS network interfaces
- **Session Management**: In-memory storage for scan state and user data

### Data Storage Solutions
- **Primary Storage**: Drizzle ORM configured for PostgreSQL with Neon Database
- **Session Storage**: In-memory storage for active scans and temporary data
- **Schema Management**: Shared TypeScript schemas with Zod validation
- **Database Migrations**: Drizzle Kit for schema migrations

### Security Scanner Engine
- **Scanner Backend**: Python-based vulnerability scanner using nmap and nvdlib
- **Network Scanning**: nmap integration for port scanning and OS detection
- **Vulnerability Database**: CVE lookup using National Vulnerability Database (NVD) API
- **Risk Assessment**: Custom scoring algorithm based on CVE severity levels
- **Progress Tracking**: Real-time progress updates via WebSocket communication

### Authentication and Authorization
- **User Management**: Basic user system with in-memory storage (expandable to database)
- **Session Handling**: Stateful sessions for scan management
- **Access Control**: Simple user-based access to scanning features

## External Dependencies

### Core Technologies
- **Database**: PostgreSQL with Neon serverless database hosting
- **ORM**: Drizzle ORM for type-safe database operations
- **UI Components**: Radix UI primitives with shadcn/ui styling
- **Styling**: Tailwind CSS with custom cybersecurity theme

### Security Tools
- **Network Scanner**: nmap (Network Mapper) for port and service discovery
- **Vulnerability Data**: National Vulnerability Database (NVD) API for CVE information
- **Python Libraries**: python-nmap, nvdlib, and requests for scanner implementation

### Development Tools
- **Build System**: Vite with TypeScript support
- **Package Manager**: npm with lockfile version 3
- **Code Quality**: TypeScript strict mode with comprehensive type checking
- **Development Environment**: Replit integration with custom error handling

### Third-party Services
- **CVE Database**: NIST National Vulnerability Database for security intelligence
- **Network Infrastructure**: Local network interface detection for automatic range discovery
- **File System**: Local file storage for scan results and temporary data

The application follows a modular architecture with clear separation between the scanning engine, web interface, and data management layers, making it scalable and maintainable for enterprise deployment.