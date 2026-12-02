package p;
public final class Main {
    public static void main(String[] args) throws Exception {
        var field = Hidden.class.getDeclaredField("SECRET");
        field.setAccessible(true);
        System.out.println(field.get(null));
        System.out.println(Hidden.value());
    }
}
