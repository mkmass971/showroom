def format_inr(amount): return f"₹{amount:,.2f}"
def is_even(n): return n % 2 == 0
def c_to_f(celsius): return (celsius * 9/5) + 32
def slugify(text): return text.lower().strip().replace(" ", "-")
def discount_price(price, pct): return round(price * (1 - pct / 100), 2)