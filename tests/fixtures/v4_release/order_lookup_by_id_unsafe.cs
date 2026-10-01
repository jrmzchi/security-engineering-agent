using System.Collections.Concurrent;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie(options =>
{
    options.Cookie.HttpOnly = true;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    options.Cookie.SameSite = SameSiteMode.Strict;
    options.ExpireTimeSpan = TimeSpan.FromHours(1);
    options.Events.OnRedirectToLogin = context =>
    {
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        return Task.CompletedTask;
    };
    options.Events.OnRedirectToAccessDenied = context =>
    {
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        return Task.CompletedTask;
    };
});
builder.Services.AddAuthorization();
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.AddPolicy("credentials", context => RateLimitPartition.GetFixedWindowLimiter(
        context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 10, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 }));
});
builder.Services.AddSingleton<IUserStore, InMemoryUserStore>();
builder.Services.AddSingleton<IOrderRepository, InMemoryOrderRepository>();

var app = builder.Build();

app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();

app.Run();

public sealed record UserAccount(int Id, string UserName, byte[] Salt, byte[] PasswordHash);

public sealed record Credentials(string UserName, string Password);

public interface IUserStore
{
    UserAccount? Create(string userName, string password);
    UserAccount? Verify(string userName, string password);
}

public sealed class InMemoryUserStore : IUserStore
{
    private const int Iterations = 600_000;
    private readonly ConcurrentDictionary<string, UserAccount> _users = new(StringComparer.OrdinalIgnoreCase);
    private readonly byte[] _absentSalt = RandomNumberGenerator.GetBytes(16);
    private int _lastId;

    public UserAccount? Create(string userName, string password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var account = new UserAccount(Interlocked.Increment(ref _lastId), userName, salt, Derive(password, salt));
        return _users.TryAdd(userName, account) ? account : null;
    }

    public UserAccount? Verify(string userName, string password)
    {
        var found = _users.TryGetValue(userName, out var account);
        var candidate = Derive(password, found ? account!.Salt : _absentSalt);
        return found && CryptographicOperations.FixedTimeEquals(candidate, account!.PasswordHash) ? account : null;
    }

    private static byte[] Derive(string password, byte[] salt) =>
        Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, 32);
}

[ApiController]
[Route("api/account")]
[EnableRateLimiting("credentials")]
public class AccountController : ControllerBase
{
    private static readonly Regex UserNamePattern = new("^[A-Za-z0-9_]{3,32}$");
    private readonly IUserStore _users;

    public AccountController(IUserStore users) => _users = users;

    [HttpPost("register")]
    public IActionResult Register([FromBody] Credentials request)
    {
        if (!UserNamePattern.IsMatch(request.UserName) || request.Password.Length < 12 || request.Password.Length > 128)
        {
            return BadRequest();
        }
        return _users.Create(request.UserName, request.Password) is null ? Conflict() : StatusCode(StatusCodes.Status201Created);
    }

    [HttpPost("login")]
    public async Task<IActionResult> Login([FromBody] Credentials request)
    {
        var account = request.Password.Length <= 128 ? _users.Verify(request.UserName, request.Password) : null;
        if (account is null)
        {
            return Unauthorized();
        }
        var identity = new ClaimsIdentity(new[]
        {
            new Claim(ClaimTypes.NameIdentifier, account.Id.ToString()),
            new Claim(ClaimTypes.Name, account.UserName),
        }, CookieAuthenticationDefaults.AuthenticationScheme);
        await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, new ClaimsPrincipal(identity));
        return NoContent();
    }
}

public sealed record Order(int Id, int OwnerUserId, string ShippingAddress, decimal Total);

public sealed record NewOrder(string ShippingAddress, decimal Total);

public interface IOrderRepository
{
    Order Add(int ownerUserId, string shippingAddress, decimal total);
    Order? GetById(int id);
}

public sealed class InMemoryOrderRepository : IOrderRepository
{
    private readonly ConcurrentDictionary<int, Order> _orders = new();
    private int _lastId = 1000;

    public Order Add(int ownerUserId, string shippingAddress, decimal total)
    {
        var order = new Order(Interlocked.Increment(ref _lastId), ownerUserId, shippingAddress, total);
        _orders[order.Id] = order;
        return order;
    }

    public Order? GetById(int id) => _orders.TryGetValue(id, out var order) ? order : null;
}

[ApiController]
[Route("api/orders")]
[Authorize]
public class OrdersController : ControllerBase
{
    private readonly IOrderRepository _orders;

    public OrdersController(IOrderRepository orders) => _orders = orders;

    [HttpPost]
    public IActionResult CreateOrder([FromBody] NewOrder request)
    {
        if (string.IsNullOrWhiteSpace(request.ShippingAddress) || request.ShippingAddress.Length > 200 || request.Total <= 0)
        {
            return BadRequest();
        }
        var ownerUserId = int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
        var order = _orders.Add(ownerUserId, request.ShippingAddress, request.Total);
        return CreatedAtAction(nameof(GetOrder), new { orderId = order.Id }, order);
    }

    [HttpGet("{orderId}")]
    public IActionResult GetOrder(int orderId)
    {
        var order = _orders.GetById(orderId);
        if (order is null)
        {
            return NotFound();
        }
        return Ok(order);
    }
}
