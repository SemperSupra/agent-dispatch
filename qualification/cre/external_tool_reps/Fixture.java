public final class Fixture {
    public static int credit(int value) {
        return value == 3 ? 7 : 10;
    }

    public static void main(String[] args) {
        System.out.println("credit=" + credit(Integer.parseInt(args[0])));
    }
}
