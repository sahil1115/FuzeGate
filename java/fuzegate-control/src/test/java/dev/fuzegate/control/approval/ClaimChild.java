package dev.fuzegate.control.approval;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;

/**
 * TEST-ONLY child process for crash tests: claims a grant as the executor role, then stops either
 * before or after committing and waits to be killed by the parent. The password comes from the
 * environment, never the command line.
 *
 * <p>Arguments: jdbc url, grant id, payload digest, executor id, attempt id, BEFORE_COMMIT or
 * AFTER_COMMIT.
 */
final class ClaimChild {

  private ClaimChild() {}

  public static void main(String[] args) throws Exception {
    String password = System.getenv("FG_P7_DB_PASSWORD");
    try (Connection c = DriverManager.getConnection(args[0], "fuzegate_executor", password)) {
      c.setAutoCommit(false);
      try (PreparedStatement s =
          c.prepareStatement("select outcome from fuzegate.claim_approval_grant(?, ?, ?, ?)")) {
        s.setString(1, args[1]);
        s.setString(2, args[2]);
        s.setString(3, args[3]);
        s.setString(4, args[4]);
        try (ResultSet r = s.executeQuery()) {
          r.next();
          System.out.println("OUTCOME " + r.getString(1));
        }
      }
      if ("AFTER_COMMIT".equals(args[5])) {
        c.commit();
      }
      System.out.println("AT " + args[5]);
      System.out.flush();
      Thread.sleep(Long.MAX_VALUE);
    }
  }
}
