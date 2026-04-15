// WARNING: This file contains intentional security vulnerabilities for testing purposes.
// DO NOT use any of this code in production.

import java.io.*;
import java.security.MessageDigest;
import java.sql.*;

public class SampleJava {

    // ── Hardcoded secrets ─────────────────────────────────────────────────────

    private static final String password = "super_secret_password_123";
    private static final String JDBC_URL = "jdbc:mysql://admin:p4ssw0rd@db.example.com:3306/mydb";
    private static final String AWS_KEY = "AKIAIOSFODNN7EXAMPLE";

    // ── SQL Injection ─────────────────────────────────────────────────────────

    public String getUser(HttpServletRequest request) throws SQLException {
        String userId = request.getParameter("user_id");
        Connection conn = DriverManager.getConnection(JDBC_URL);
        Statement stmt = conn.createStatement();
        // Vulnerable: string concatenation in executeQuery
        ResultSet rs = stmt.executeQuery("SELECT * FROM users WHERE id = " + userId);
        return rs.getString(1);
    }

    public String searchByName(HttpServletRequest request) throws SQLException {
        String name = request.getParameter("name");
        Connection conn = DriverManager.getConnection(JDBC_URL);
        Statement stmt = conn.createStatement();
        // Vulnerable: String.format in SQL
        String query = String.format("SELECT * FROM products WHERE name = '%s'", name);
        ResultSet rs = stmt.executeQuery(query);
        return rs.getString(1);
    }

    // ── Command Injection ─────────────────────────────────────────────────────

    public String pingHost(HttpServletRequest request) throws IOException {
        String host = request.getParameter("host");
        // Vulnerable: Runtime.exec with user input
        Process p = Runtime.getRuntime().exec("ping -c 4 " + request.getParameter("target"));
        return new String(p.getInputStream().readAllBytes());
    }

    public String runProcess(HttpServletRequest request) throws IOException {
        // Vulnerable: ProcessBuilder with user input
        ProcessBuilder pb = new ProcessBuilder(request.getParameter("cmd"), "-l");
        Process p = pb.start();
        return new String(p.getInputStream().readAllBytes());
    }

    // ── Path Traversal ────────────────────────────────────────────────────────

    public String readFile(HttpServletRequest request) throws IOException {
        // Vulnerable: new File() with user input
        File file = new File(request.getParameter("filename"));
        return new String(file.toString().getBytes());
    }

    // ── Insecure Configuration ────────────────────────────────────────────────

    public String hashMd5(String input) throws Exception {
        // Vulnerable: MD5 for security-sensitive hashing
        MessageDigest md = MessageDigest.getInstance("MD5");
        return new String(md.digest(input.getBytes()));
    }

    public String hashSha1(String input) throws Exception {
        // Vulnerable: SHA-1 has known weaknesses
        MessageDigest sha = MessageDigest.getInstance("SHA-1");
        return new String(sha.digest(input.getBytes()));
    }

    private static final String ANALYTICS_URL = "http://analytics.example.com/track";
}
